const REDACTED = "[redacted]";
const TOKEN = String.raw`[^\s;,"']+`;
const HEADER_TOKEN = String.raw`[^\s;,"'\x60]+`;
const CREDENTIAL = String.raw`(?=[^\s;,"'\x60]*[\d=+/A-Z])` + HEADER_TOKEN;
const VALUE = String.raw`(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|` + TOKEN + ")";
const SEP = String.raw`(?:[_-]|%5[Ff]|%2[Dd])`;
const SECRET_ENV_KEY = String.raw`(?:API_KEY|[A-Za-z_][A-Za-z0-9_]*_API_KEY|[A-Za-z_][A-Za-z0-9_]*_TOKEN|[A-Za-z_][A-Za-z0-9_]*_SECRET)`;
const SECRET_FIELD = String.raw`(?:authorization|api[_-]?key|x-api-key|auth_token|access_token|refresh_token|id_token|token|secret|client_secret|password|hf_token|openai_api_key|anthropic_api_key)`;
const SECRET_QUERY = String.raw`(?:api${SEP}?key|(?:access|auth|hf|refresh|id)${SEP}token|token|key|(?:client${SEP})?secret|password|(?:openai|anthropic)${SEP}api${SEP}key)`;
const SECRET_FORM = String.raw`(?:api_key|(?:access|refresh|id)_token|client_secret|password)`;
const SECRET_FLAG = String.raw`(?:api-key|apikey|api_token|auth-token|access-token|hf-token|token|secret|client-secret|password)`;
const caseless = (word: string): string =>
  [...word].map((c) => (/[a-z]/i.test(c) ? `[${c.toUpperCase()}${c.toLowerCase()}]` : c)).join("");
const AUTH_SCHEME = `(?:${["basic", "token", "bot"].map(caseless).join("|")})`;
const AUTHORIZATION = caseless("authorization");
const X_API_KEY = caseless("x-api-key");
const HEADER_START = String.raw`(?:^|["'\x60])\s*`;
const QUERY_VALUE = String.raw`[^&\s#"'\x60]*(?<![)\]>.,;:!?])`;

const SECRET_RULES: ReadonlyArray<readonly [RegExp, string]> = [
  [/(Authorization:\s*Digest\s+)[^\r\n]+/gi, `$1${REDACTED}`],
  [/(["']Authorization["']\s*,\s*(["'\x60])\s*Digest\s+)(?:\\.|(?!\2)[^\\])+/gi, `$1${REDACTED}`],
  [new RegExp(String.raw`(Authorization:\s*Bearer\s+)` + HEADER_TOKEN, "gi"), `$1${REDACTED}`],
  [
    new RegExp(`(${HEADER_START}${AUTHORIZATION}:\\s*${AUTH_SCHEME}\\s+)` + HEADER_TOKEN, "g"),
    `$1${REDACTED}`,
  ],
  [new RegExp(`(${AUTHORIZATION}:\\s*${AUTH_SCHEME}\\s+)` + CREDENTIAL, "g"), `$1${REDACTED}`],
  [new RegExp(String.raw`(["'\x60]\s*Bearer\s+)` + HEADER_TOKEN, "gi"), `$1${REDACTED}`],
  [
    new RegExp(String.raw`(["']Authorization["']\s*,\s*["'\x60]\s*(?:Bearer|Basic|Token|Bot)\s+)` + HEADER_TOKEN, "gi"),
    `$1${REDACTED}`,
  ],
  [new RegExp(`(${HEADER_START}${X_API_KEY}:\\s*)` + HEADER_TOKEN, "g"), `$1${REDACTED}`],
  [new RegExp(String.raw`((?<![\w-])` + X_API_KEY + String.raw`:\s*)` + CREDENTIAL, "g"), `$1${REDACTED}`],
  [new RegExp(String.raw`((?:^|[\s;{"'|&\x60]|export\s+)` + SECRET_ENV_KEY + String.raw`\s*=\s*)` + VALUE, "g"), `$1${REDACTED}`],
  [
    new RegExp(String.raw`((?<![\w-])["']?` + SECRET_FIELD + String.raw`["']?\s*:\s*)(["'])(?:\\.|(?!\2)[^\\])*\2`, "gi"),
    `$1$2${REDACTED}$2`,
  ],
  [new RegExp(String.raw`((?:^|\s)--` + SECRET_FLAG + String.raw`)(\s+|=)` + VALUE, "gi"), `$1$2${REDACTED}`],
  [new RegExp(String.raw`([?&]` + SECRET_QUERY + "=)" + QUERY_VALUE, "gi"), `$1${REDACTED}`],
  [new RegExp(String.raw`((?:^|[\s"'\x60])` + SECRET_FORM + "=)" + QUERY_VALUE, "g"), `$1${REDACTED}`],
  [/(?<![A-Za-z0-9])(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{16,})/g, REDACTED],
];

export const redactSecretLine = (line: string): string =>
  SECRET_RULES.reduce((text, [pattern, replacement]) => text.replace(pattern, replacement), line);

export const redactSecrets = (content: string): string =>
  content
    .split(/(\r?\n)/)
    .map((part, index) => (index % 2 === 0 ? redactSecretLine(part) : part))
    .join("");
