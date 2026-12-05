const REDACTED = "[redacted]";
const TOKEN = String.raw`[^\s;,"']+`;
const SECRET_ENV_KEY = String.raw`(?:HF_TOKEN|HUGGING_FACE_HUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|[A-Za-z_][A-Za-z0-9_]*_API_KEY|[A-Za-z_][A-Za-z0-9_]*_TOKEN)`;

const SECRET_RULES: ReadonlyArray<readonly [RegExp, string]> = [
  [new RegExp(String.raw`(Authorization:\s*Bearer\s+)` + TOKEN, "gi"), `$1${REDACTED}`],
  [new RegExp(String.raw`((?:^|[\r\n])[Xx]-[Aa]pi-[Kk]ey:\s+)` + TOKEN, "g"), `$1${REDACTED}`],
  [
    new RegExp(String.raw`((?:^|[\s;{"'|&]|export\s+)` + SECRET_ENV_KEY + String.raw`\s*=\s*)(?:"[^"]*"|'[^']*'|` + TOKEN + ")", "g"),
    `$1${REDACTED}`,
  ],
  [
    /(["']?(?:api_key|api-key|apikey|auth_token|access_token|token|secret|password|hf_token|openai_api_key|anthropic_api_key)["']?\s*:\s*)(["'])[^"']*\2/gi,
    `$1$2${REDACTED}$2`,
  ],
  [
    new RegExp(String.raw`(\s)(--(?:api-key|apikey|api_token|auth-token|access-token|hf-token|token|secret|password))\s+` + TOKEN, "gi"),
    `$1$2 ${REDACTED}`,
  ],
  [
    /([?&])(api_key|api-key|apikey|token|access_token|auth_token|key|secret|hf_token|openai_api_key|anthropic_api_key)=([^&\s#]*)/gi,
    `$1$2=${REDACTED}`,
  ],
  [/\b(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{16,})/g, REDACTED],
];

export const redactSecretLine = (line: string): string =>
  SECRET_RULES.reduce((text, [pattern, replacement]) => text.replace(pattern, replacement), line);

export const redactSecrets = (content: string): string =>
  content
    .split(/(\r?\n)/)
    .map((part, index) => (index % 2 === 0 ? redactSecretLine(part) : part))
    .join("");
