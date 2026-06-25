/**
 * Mini SIEM Machine Learning Engine
 * Implements client-side log feature extraction, a supervised Naive Bayes classifier
 * for threat categorization, and a distance-based anomaly score generator.
 */

export class SIEMMinsEngine {
  constructor() {
    this.classes = ['Normal', 'SQL Injection', 'SSH Brute Force', 'DDoS Attack', 'RCE Command'];
    
    // Model parameters: prior probabilities for each class
    this.priors = {
      'Normal': 0.80,
      'SQL Injection': 0.05,
      'SSH Brute Force': 0.05,
      'DDoS Attack': 0.07,
      'RCE Command': 0.03
    };

    // Pre-trained feature likelihoods: P(Feature = 1 | Class)
    // Features: [sqliPattern, bruteForceFail, highFrequency, rceCommand, pathTraversal, longMessage, offHours]
    this.likelihoods = {
      'Normal':          [0.001, 0.005, 0.01,  0.001, 0.001, 0.01, 0.15],
      'SQL Injection':    [0.98,  0.02,  0.05,  0.10,  0.30,  0.60, 0.40],
      'SSH Brute Force':  [0.01,  0.99,  0.90,  0.05,  0.01,  0.05, 0.50],
      'DDoS Attack':      [0.01,  0.05,  0.99,  0.01,  0.01,  0.02, 0.30],
      'RCE Command':      [0.10,  0.10,  0.05,  0.95,  0.60,  0.30, 0.45]
    };

    // Configuration
    this.anomalyThreshold = 0.65; // User adjustable threshold
  }

  /**
   * Extract numeric binary features from a log entry
   * @param {object} log - Raw log message and metadata
   * @param {Array} history - Recent logs from the same IP (for frequency-based metrics)
   */
  extractFeatures(log, history = []) {
    const msg = (log.message || '').toLowerCase();
    const service = (log.service || '').toLowerCase();
    
    // Feature 1: SQL Injection patterns
    const sqliRegex = /union\s+select|select\s+.*from|insert\s+into|'or\s+1\s*=\s*1|"\s*or\s*"\d+"\s*=\s*"\d+|drop\s+table|information_schema|--/i;
    const sqliPattern = sqliRegex.test(msg) ? 1 : 0;

    // Feature 2: Failed login/auth indicators
    const isAuthFailure = msg.includes('fail') || msg.includes('invalid') || msg.includes('unauthorized') || msg.includes('rejected') || msg.includes('access denied');
    const isSSHOrAuth = service.includes('ssh') || service.includes('auth') || msg.includes('login') || msg.includes('ssh');
    
    // Count failed logins from same IP in last 60 seconds
    const recentFails = history.filter(h => {
      const hMsg = h.message.toLowerCase();
      const hService = h.service.toLowerCase();
      const isHAuthFailure = hMsg.includes('fail') || hMsg.includes('invalid') || hMsg.includes('unauthorized');
      const isHSSH = hService.includes('ssh') || hService.includes('auth') || hMsg.includes('login');
      return isHAuthFailure && isHSSH;
    }).length;
    const bruteForceFail = (isAuthFailure && isSSHOrAuth) || recentFails >= 3 ? 1 : 0;

    // Feature 3: High frequency (port scan/DDoS)
    // Count events from same IP in last 10 seconds
    const highFrequency = history.length >= 8 ? 1 : 0;

    // Feature 4: Remote Code Execution/Commands
    const rceRegex = /rm\s+-rf|wget\s+|curl\s+.*|bash\s+-i|sh\s+-c|chmod\s+\+x|python\s+-c|nc\s+-e|system\s*\(|exec\s*\(/i;
    const rceCommand = rceRegex.test(msg) ? 1 : 0;

    // Feature 5: Path Traversal
    const traversalRegex = /\.\.\/|\.\.\\|etc\/passwd|boot\.ini|win\.ini|windows\/system32/i;
    const pathTraversal = traversalRegex.test(msg) ? 1 : 0;

    // Feature 6: Extremely long message (payload size anomaly)
    const longMessage = msg.length > 250 ? 1 : 0;

    // Feature 7: Off-hours activity (11 PM - 5 AM local time)
    let offHours = 0;
    if (log.timestamp) {
      const hour = new Date(log.timestamp).getHours();
      if (hour >= 23 || hour <= 5) offHours = 1;
    }

    return [sqliPattern, bruteForceFail, highFrequency, rceCommand, pathTraversal, longMessage, offHours];
  }

  /**
   * Run Naive Bayes classification on a feature vector
   * Returns posteriors for all classes and the predicted class
   */
  classify(features) {
    const posteriors = {};
    let maxProb = -Infinity;
    let predictedClass = 'Normal';

    for (const c of this.classes) {
      // Start with log-prior: log(P(Class))
      let logScore = Math.log(this.priors[c]);

      // Add log-likelihoods: log(P(Feature_i | Class))
      for (let i = 0; i < features.length; i++) {
        const likelihood = this.likelihoods[c][i];
        if (features[i] === 1) {
          logScore += Math.log(likelihood);
        } else {
          logScore += Math.log(1 - likelihood);
        }
      }

      posteriors[c] = logScore;
      if (logScore > maxProb) {
        maxProb = logScore;
        predictedClass = c;
      }
    }

    // Convert log-probabilities back to standard probabilities for UI display (Softmax-like scaling)
    const expScores = {};
    let sumExp = 0;
    for (const c of this.classes) {
      expScores[c] = Math.exp(posteriors[c] - maxProb); // Subtract max to prevent overflow
      sumExp += expScores[c];
    }

    const probabilities = {};
    for (const c of this.classes) {
      probabilities[c] = Number((expScores[c] / sumExp).toFixed(4));
    }

    return {
      predictedClass,
      confidence: probabilities[predictedClass],
      probabilities
    };
  }

  /**
   * Calculates an anomaly score (0.0 to 1.0) using distance from Normal class behavior
   */
  calculateAnomalyScore(features) {
    // Normal template likelihoods: likelihoods['Normal']
    const normalProfile = this.likelihoods['Normal'];
    
    // Compute distance: how much does this log deviate from the Normal feature profile?
    let distance = 0;
    for (let i = 0; i < features.length; i++) {
      const diff = features[i] - normalProfile[i];
      // Weighted features: certain indicators represent higher inherent risk
      const weights = [1.5, 1.2, 1.0, 1.5, 1.4, 0.8, 0.4];
      distance += Math.pow(diff * weights[i], 2);
    }
    
    // Normalize distance to [0, 1] using standard sigmoid-like function
    const anomalyScore = 1 - Math.exp(-distance * 0.4);
    return Number(anomalyScore.toFixed(3));
  }

  /**
   * Process a single log and return threat predictions
   */
  analyzeLog(log, history = []) {
    const features = this.extractFeatures(log, history);
    const classification = this.classify(features);
    const anomalyScore = this.calculateAnomalyScore(features);
    
    // Threat level mapping
    let level = 'INFO';
    let isAlert = false;

    if (classification.predictedClass !== 'Normal' || anomalyScore >= this.anomalyThreshold) {
      isAlert = true;
      if (classification.predictedClass === 'RCE Command' || anomalyScore > 0.85) {
        level = 'CRITICAL';
      } else if (classification.predictedClass === 'SQL Injection' || classification.predictedClass === 'DDoS Attack') {
        level = 'ERROR';
      } else {
        level = 'WARN';
      }
    } else {
      // Check rules-based severity
      if (log.message && (log.message.includes('fail') || log.message.includes('warn'))) {
        level = 'WARN';
      }
    }

    return {
      features,
      predictedClass: classification.predictedClass,
      confidence: classification.confidence,
      probabilities: classification.probabilities,
      anomalyScore,
      suggestedLevel: level,
      isAlert
    };
  }

  /**
   * Train the Naive Bayes model in the browser using current database logs
   * @param {Array} labeledLogs - Dataset of logs with manual/pre-classified threat labels
   */
  train(labeledLogs) {
    if (labeledLogs.length < 10) return false;

    // Reset priors and likelihood counters
    const classCounts = {};
    const featureClassCounts = {};
    
    for (const c of this.classes) {
      classCounts[c] = 0;
      featureClassCounts[c] = Array(7).fill(0); // 7 features
    }

    // Accumulate counts
    for (const log of labeledLogs) {
      const c = log.threatType || 'Normal';
      if (!this.classes.includes(c)) continue;
      
      classCounts[c]++;
      
      // Calculate features
      const features = this.extractFeatures(log);
      for (let i = 0; i < features.length; i++) {
        if (features[i] === 1) {
          featureClassCounts[c][i]++;
        }
      }
    }

    // Update Priors and Likelihoods using Laplace Smoothing (+1)
    const totalLogs = labeledLogs.length;
    for (const c of this.classes) {
      const count = classCounts[c];
      
      // Prior P(Class)
      this.priors[c] = (count + 1) / (totalLogs + this.classes.length);

      // Likelihood P(Feature_i = 1 | Class)
      for (let i = 0; i < 7; i++) {
        const featCount = featureClassCounts[c][i];
        // Laplace smoothing: (count + 1) / (total_class_logs + 2) since features are binary [0, 1]
        this.likelihoods[c][i] = (featCount + 1) / (count + 2);
      }
    }

    return true;
  }
}
export const mlEngine = new SIEMMinsEngine();
