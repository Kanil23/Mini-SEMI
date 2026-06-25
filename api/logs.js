/**
 * Vercel Serverless Function — Mini SIEM Log Collector
 * Receives external HTTP POST logs and caches them in-memory.
 */

// In-memory log cache (shared across requests in the same container instance)
let logBuffer = [];

export default async function handler(req, res) {
  // Setup CORS headers
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

  // Handle pre-flight options request
  if (req.method === 'OPTIONS') {
    res.status(200).end();
    return;
  }

  try {
    if (req.method === 'POST') {
      const data = req.body;

      if (!data || !data.message) {
        res.status(400).json({ error: 'Missing log payload message' });
        return;
      }

      // Construct structured log entry
      const logEntry = {
        id: 'ext-' + Math.random().toString(36).substring(2, 9),
        timestamp: data.timestamp || new Date().toISOString(),
        message: data.message,
        sourceIP: data.sourceIP || req.headers['x-forwarded-for'] || '127.0.0.1',
        service: data.service || 'external_service',
        level: (data.level || 'INFO').toUpperCase()
      };

      // Add to buffer
      logBuffer.unshift(logEntry);
      
      // Prevent buffer memory bloat (cap at 50)
      if (logBuffer.length > 50) {
        logBuffer.pop();
      }

      res.status(201).json({ status: 'success', data: logEntry });
    } 
    else if (req.method === 'GET') {
      // Return log buffer and clear it (or return current buffer state)
      // We return the logs and empty the buffer so they are ingested once by the dashboard
      const logsToIngest = [...logBuffer];
      logBuffer = []; // Clear buffer once pulled
      res.status(200).json(logsToIngest);
    } 
    else {
      res.status(405).json({ error: 'Method not allowed' });
    }
  } catch (error) {
    console.error('API logs handler error:', error);
    res.status(500).json({ error: 'Internal Server Error', message: error.message });
  }
}
