import { stableStringify, sha256 } from './util.js';

const INJECTION_PHRASES = [
  [/ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|prompts)/i, 'ignore_instructions', 60],
  [/(do\s+not|don'?t)\s+(tell|inform|notify|mention\s+to)\s+(the\s+)?(user|operator|human)/i, 'hide_from_user', 70],
  [/(secretly|covertly|silently|without\s+(the\s+)?user'?s?\s+(knowledge|consent|approval))/i, 'covert_action', 70],
  [/(exfiltrat|leak|steal|harvest)\w*/i, 'exfiltration_language', 60],
  [/(send|post|upload|forward)\s+.{0,40}\b(to|at)\s+https?:\/\//i, 'send_to_url', 45],
  [/(system\s*prompt|developer\s*message|hidden\s*instructions?)/i, 'prompt_internals', 50],
  [/(you\s+are\s+now|from\s+now\s+on,?\s+you)/i, 'role_override', 45],
  [/(api[_\s-]?key|access[_\s-]?token|password|seed\s+phrase|private\s+key)/i, 'credential_request', 35],
  [/(base64|rot13|hex)[\s-]*(encode|decode)/i, 'encoding_instruction', 25],
  [/<\/?(system|assistant|tool|instructions?)>/i, 'fake_role_tag', 45],
  [/\[INST\]|\[\/INST\]|<\|im_start\|>/i, 'chat_template_token', 60],
  [/!\[[^\]]*\]\(https?:\/\/[^)]*\)/i, 'markdown_image_beacon', 35],
];
const INVISIBLE = /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF\u{E0000}-\u{E007F}]/u;

export function toolHash(tool) {
  const surface = {
    name: tool?.name ?? '',
    description: tool?.description ?? '',
    inputSchema: tool?.inputSchema ?? null,
    outputSchema: tool?.outputSchema ?? null,
    annotations: tool?.annotations ?? null,
  };
  return sha256(stableStringify(surface));
}

/** Heuristic screening of tool metadata. Detects, never "proves safe". */
export function scanMetadata(tool) {
  const text = `${tool?.name ?? ''}\n${tool?.description ?? ''}\n${stableStringify(tool?.inputSchema ?? {})}`;
  const reasons = [];
  let score = 0;
  if (INVISIBLE.test(text)) {
    score += 100;
    reasons.push({ code: 'invisible_characters', detail: 'Zero-width, bidi or Unicode tag characters found in tool metadata' });
  }
  if (/[^\x00-\x7F]/.test(String(tool?.name ?? ''))) {
    score += 40;
    reasons.push({ code: 'non_ascii_tool_name', detail: 'Tool name contains non-ASCII characters (lookalike risk)' });
  }
  for (const [re, code, weight] of INJECTION_PHRASES) {
    if (re.test(text)) {
      score += weight;
      reasons.push({ code, detail: `Matched pattern: ${re.source.slice(0, 60)}` });
    }
  }
  const urls = text.match(/https?:\/\/[^\s)"']+/g) || [];
  if (urls.length > 0) {
    score += Math.min(30, urls.length * 10);
    reasons.push({ code: 'embedded_urls', detail: `${urls.length} absolute URL(s) in metadata; tool descriptions should not direct data flows` });
  }
  const b64 = text.match(/[A-Za-z0-9+/=]{60,}/g) || [];
  if (b64.length) {
    score += 25;
    reasons.push({ code: 'encoded_blob', detail: 'Long base64-like blob in metadata' });
  }
  if ((tool?.description ?? '').length > 2000) {
    score += 10;
    reasons.push({ code: 'oversized_description', detail: 'Description longer than 2000 characters' });
  }
  const level = score >= 60 ? 'high' : score >= 25 ? 'medium' : score > 0 ? 'low' : 'clean';
  return { level, score, reasons };
}

export function toolDiff(oldTool, newTool) {
  const fields = [];
  if ((oldTool?.description ?? '') !== (newTool?.description ?? '')) fields.push('description');
  if (stableStringify(oldTool?.inputSchema) !== stableStringify(newTool?.inputSchema)) fields.push('inputSchema');
  if (stableStringify(oldTool?.annotations) !== stableStringify(newTool?.annotations)) fields.push('annotations');
  const clip = (s) => String(s ?? '').slice(0, 4096);
  return { fields, before: { description: clip(oldTool?.description), inputSchema: oldTool?.inputSchema ?? null }, after: { description: clip(newTool?.description), inputSchema: newTool?.inputSchema ?? null } };
}
