
import {
  analyzeLocalUrl,
  analyzeLocalMessage,
  analyzeLocalFile
} from "./fallbackEngine";

export const localNotice =
  "Browser analysis — live intelligence unavailable. " +
  "Local result not saved. If a server request was attempted, " +
  "its completion status may be unknown.";

export function checkAvailability(response) {
  if (response.status === 429 || response.status >= 500) {
    const error = new Error("Analysis service unavailable.");
    error.fallbackAllowed = true;
    throw error;
  }
  return response;
}

export async function scannerFetch(request, options) {
  if (navigator.onLine === false) {
    const error = new Error("Device offline.");
    error.fallbackAllowed = true;
    throw error;
  }

  let response;

  try {
    response = await fetch(request, {
      ...options,
      signal: options?.signal || AbortSignal.timeout(30000)
    });
  } catch (cause) {
    if (cause instanceof TypeError ||
        cause.name === "TimeoutError") {
      const error = new Error("Network service unavailable.");
      error.fallbackAllowed = true;
      throw error;
    }
    throw cause;
  }

  return checkAvailability(response);
}

export function localUrl(value) {
  const data = analyzeLocalUrl(value);

  return {
    ...data,
    summary: localNotice + " " + data.summary,
    threat_intelligence_matches: [],
    scannedAt: new Date().toISOString()
  };
}

export function localMessage(content, channel, sender, subject) {
  const data = analyzeLocalMessage(
    content, channel, sender, subject
  );

  return {
    ...data,
    summary: localNotice + " " + data.summary,
    message_analysis: {
      ...data,
      attachment_reference_count:
        data.attachment_references.length
    },
    threat_intelligence_matches: [],
    scannedAt: new Date().toISOString()
  };
}

export async function localFile(file) {
  const data = await analyzeLocalFile(file);

  return {
    ...data,
    risk_category: data.threat_category,
    size_bytes: file.size,
    detected_format: "Limited local signature inspection",
    disclaimer: localNotice +
      " A low score does not establish file safety.",
    indicators: data.file_indicators,
    hashes: data.sha256 ? {sha256: data.sha256} : {},
    archive: null
  };
}
