import express from 'express';
import path from 'path';
import fs from 'fs';
import dotenv from 'dotenv';
import { GoogleGenAI } from '@google/genai';

dotenv.config();

const app = express();
const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

app.use(express.json({ limit: '1mb' }));

const hasGeminiKey = () => Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY.trim() !== '');

function getGeminiClient(): GoogleGenAI {
  return new GoogleGenAI({
    apiKey: process.env.GEMINI_API_KEY,
    httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
  });
}

app.get('/api/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'adaptive-deception-mesh-web',
    geminiConfigured: hasGeminiKey(),
    paidImageModelEnabled: false,
    timestamp: new Date().toISOString(),
  });
});

app.post('/api/ai/report', async (req, res) => {
  if (!hasGeminiKey()) {
    res.status(503).json({
      error: 'GEMINI_API_KEY is not configured on the server. Use the Offline Template report engine or configure GEMINI_API_KEY in Settings > Secrets.',
    });
    return;
  }

  const { incident, events, decisions, telemetry, graphSummary } = req.body ?? {};
  if (!incident || typeof incident !== 'object' || typeof incident.id !== 'string') {
    res.status(400).json({ error: 'Invalid request payload: incident object with string id is required.' });
    return;
  }

  const boundedContext = JSON.stringify({
    incident: {
      id: String(incident.id).slice(0, 64),
      title: String(incident.title ?? '').slice(0, 200),
      status: String(incident.status ?? '').slice(0, 40),
      severityScore: Number(incident.severityScore ?? 0),
      severityClass: String(incident.severityClass ?? '').slice(0, 32),
      suspicionScore: Number(incident.suspicionScore ?? 0),
      evidenceConfidence: String(incident.evidenceConfidence ?? '').slice(0, 32),
      affectedUsers: Array.isArray(incident.affectedUsers) ? incident.affectedUsers.slice(0, 10) : [],
      affectedDevices: Array.isArray(incident.affectedDevices) ? incident.affectedDevices.slice(0, 10) : [],
      relatedIps: Array.isArray(incident.relatedIps) ? incident.relatedIps.slice(0, 10) : [],
      correlationReasons: Array.isArray(incident.correlationReasons) ? incident.correlationReasons.slice(0, 10) : [],
      attackSequence: Array.isArray(incident.attackSequence) ? incident.attackSequence.slice(0, 12) : [],
      threatIndicators: Array.isArray(incident.threatIndicators) ? incident.threatIndicators.slice(0, 15) : [],
    },
    eventsCount: Array.isArray(events) ? events.length : 0,
    sampleEvents: Array.isArray(events) ? events.slice(0, 12) : [],
    decisions: Array.isArray(decisions) ? decisions.slice(0, 8) : [],
    telemetry: Array.isArray(telemetry) ? telemetry.slice(0, 8) : [],
    graphSummary: graphSummary && typeof graphSummary === 'object' ? graphSummary : {},
  });

  if (boundedContext.length > 24000) {
    res.status(400).json({ error: 'Investigation context exceeds maximum allowed size.' });
    return;
  }

  try {
    const ai = getGeminiClient();
    const interaction = await ai.interactions.create({
      model: 'gemini-helium',
      system_instruction: [
        'You are a Senior SOC Analyst assistant preparing a factual, sober, structured incident investigation report for Adaptive Deception Mesh (ADM).',
        'Clearly distinguish observed synthetic evidence from inferred conclusions.',
        'Explicitly state that suspicion scores are experimental demonstration rules, not calibrated attack probabilities.',
        'Explicitly label deception actions and decoy telemetry as graph-based simulations.',
        'Format the report in clean Markdown using these exact sections:',
        '1. Executive Summary',
        '2. Incident Details',
        '3. Observed Security Alerts',
        '4. Affected Entities',
        '5. Possible Attack Sequence (Inferred)',
        '6. Severity, Suspicion, and Evidence Confidence Assessment',
        '7. Threat Indicators (Demonstration Data)',
        '8. Adaptive Deception Decisions & Graph B Transformation Results',
        '9. Simulated Decoy Telemetry & Graph A Feedback Loop',
        '10. Supporting Evidence vs. Uncertainties',
        '11. Defensive Recommendations',
      ].join('\n'),
      input: `Generate the complete investigation report for this synthetic incident dataset:\n\n${boundedContext}`,
      store: false,
    });

    const reportText = interaction.output_text?.trim();
    if (!reportText) {
      res.status(502).json({ error: 'Model returned an empty report response.' });
      return;
    }

    res.json({
      engine: 'gemini-helium',
      generatedAt: new Date().toISOString(),
      markdownContent: reportText,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unknown upstream AI error';
    res.status(502).json({
      error: `AI report generation failed: ${message}`,
    });
  }
});

async function startServer() {
  if (!isProduction) {
    const { createServer } = await import('vite');
    const vite = await createServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distPath)) {
      app.use(express.static(distPath));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distPath, 'index.html'));
      });
    }
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Adaptive Deception Mesh server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
