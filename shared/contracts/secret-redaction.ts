const REDACTED = "[redacted]";
const TOKEN = String.raw`[^\s;,"'\x60]+`;
const VALUE = String.raw`(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|` + TOKEN + ")";
const SEP = String.raw`(?:[_-]|%5[Ff]|%2[Dd])`;
const SECRET_ENV_KEY = String.raw`(?:API_KEY|[A-Za-z_][A-Za-z0-9_]*_API_KEY|[A-Za-z_][A-Za-z0-9_]*_TOKEN|[A-Za-z_][A-Za-z0-9_]*_SECRET)`;
const SECRET_FIELD = String.raw`(?:authorization|api[_-]?key|x-api-key|auth_token|access_token|refresh_token|id_token|token|secret|client_secret|password|hf_token|openai_api_key|anthropic_api_key)`;
const SECRET_QUERY = String.raw`(?:api${SEP}?key|(?:access|auth|hf|refresh|id)${SEP}token|token|key|(?:client${SEP})?secret|password|(?:openai|anthropic)${SEP}api${SEP}key)`;
const SECRET_FLAG = String.raw`(?:api-key|apikey|api_token|auth-token|access-token|hf-token|token|secret|client-secret|password)`;
const AUTH_SCHEME = String.raw`(?:Bearer|Basic|Token|Bot|Digest)`;

const SECRET_RULES: ReadonlyArray<readonly [RegExp, string]> = [
  [new RegExp(String.raw`(Authorization:\s*` + AUTH_SCHEME + String.raw`\s+)` + TOKEN, "gi"), `$1${REDACTED}`],
  [new RegExp(String.raw`(["'\x60]\s*Bearer\s+)` + TOKEN, "gi"), `$1${REDACTED}`],
  [new RegExp(String.raw`((?<![\w-])X-Api-Key:\s*)` + TOKEN, "gi"), `$1${REDACTED}`],
  [new RegExp(String.raw`((?:^|[\s;{"'|&]|export\s+)` + SECRET_ENV_KEY + String.raw`\s*=\s*)` + VALUE, "g"), `$1${REDACTED}`],
  [
    new RegExp(String.raw`((?<![\w-])["']?` + SECRET_FIELD + String.raw`["']?\s*:\s*)(["'])(?:\\.|(?!\2)[^\\])*\2`, "gi"),
    `$1$2${REDACTED}$2`,
  ],
  [new RegExp(String.raw`((?:^|\s)--` + SECRET_FLAG + String.raw`)(\s+|=)` + VALUE, "gi"), `$1$2${REDACTED}`],
  [new RegExp(String.raw`([?&]` + SECRET_QUERY + String.raw`=)[^&\s#"'\x60]*(?<![)\]>.,;:!?])`, "gi"), `$1${REDACTED}`],
  [/(?<![A-Za-z0-9])(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{16,})/g, REDACTED],
];

export const redactSecretLine = (line: string): string =>
  SECRET_RULES.reduce((text, [pattern, replacement]) => text.replace(pattern, replacement), line);

export const redactSecrets = (content: string): string =>
  content
    .split(/(\r?\n)/)
    .map((part, index) => (index % 2 === 0 ? redactSecretLine(part) : part))
    .join("");
