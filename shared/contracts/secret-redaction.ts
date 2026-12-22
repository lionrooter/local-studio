const REDACTED = "[redacted]";
const TOKEN = String.raw`[^\s;,"'&]+`;
const HEADER_TOKEN = String.raw`[^\s;,"'\x60]+`;
const CREDENTIAL = String.raw`(?=[^\s;,"'\x60]*[\d=+/A-Z])` + HEADER_TOKEN;
const VALUE = String.raw`(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|` + TOKEN + ")";
const SEP = String.raw`(?:[_-]|%5[Ff]|%2[Dd])`;
const SECRET_ENV_KEY = String.raw`(?:API_KEY|Pwd|AccountKey|SharedAccessKey|PASSWORD|PASSWD|PASSPHRASE|SECRET|[A-Za-z_][A-Za-z0-9_]*(?:_API_KEY|_KEY_BASE|_SECRET_BASE|_TOKEN|_SECRET|_KEY|_PASSWORD|_PASSWD|_PASSPHRASE|_PASS|_PWD|_CREDENTIALS?))`;
const SECRET_FIELD = String.raw`(?:authorization|api[_-]?key|x-api-key|ocp-apim-subscription-key|subscription[_-]?key|auth_token|access_token|refresh_token|id_token|token|secret|secret_key|secret_key_base|client_secret|password|hf_token|openai_api_key|anthropic_api_key)`;
const SECRET_ASSIGN_FIELD = String.raw`(?:[A-Za-z_][A-Za-z0-9_]*(?:_PASSWORD|_SECRET|_SECRET_KEY|_ACCESS_KEY|_PRIVATE_KEY|_MASTER_KEY|_KEY_BASE|_SECRET_BASE|_API_KEY|_ACCESS_TOKEN|_AUTH_TOKEN|_REFRESH_TOKEN|_SESSION_TOKEN|_ID_TOKEN|_API_TOKEN)|password|passwd|secret|secret_key|secret_key_base|client_secret|api[_-]?key|subscription[_-]?key|ocp-apim-subscription-key|token|access_token|auth_token|refresh_token|id_token|client_token|hf_token|openai_api_key|anthropic_api_key)`;
const PAIR_CALL_FIELD = String.raw`(?:authorization|x-api-key|api-key|ocp-apim-subscription-key|subscription[_-]?key)`;
const SECRET_QUERY = String.raw`(?:api${SEP}?key|(?:access|auth|hf|refresh|id)${SEP}token|token|key|(?:client${SEP})?secret|password|subscription${SEP}key|sig|signature|(?:openai|anthropic)${SEP}api${SEP}key|X-Amz-(?:Signature|Security-Token|Credential)|X-Goog-(?:Signature|Credential)|session_?id|jsessionid|phpsessid|samlresponse)`;
const SECRET_FORM = String.raw`(?:api[_-]key|(?:access|refresh|id)_token|client_secret|password)`;
const SECRET_FLAG = String.raw`(?:api-key|apikey|api_token|auth-token|access-token|hf-token|token|secret|client-secret|password)`;
const caseless = (word: string): string =>
  [...word].map((c) => (/[a-z]/i.test(c) ? `[${c.toUpperCase()}${c.toLowerCase()}]` : c)).join("");
const AUTH_SCHEME = `(?:${["basic", "token", "bot"].map(caseless).join("|")})`;
const AUTHORIZATION = caseless("authorization");
const X_API_KEY = caseless("x-api-key");
const API_KEY = caseless("api-key");
const APIM_KEY = caseless("ocp-apim-subscription-key");
const HEADER_START = String.raw`(?:^|["'\x60])\s*`;
const HEADER_START_VALUE = HEADER_TOKEN + String.raw`(?=\s*(?:$|["'\x60;,]))`;
const QUERY_VALUE = String.raw`[^&\s#"'\x60]*(?<![)\]>.,;:!?])`;
const QUOTED_OR_BARE = String.raw`(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^&\s#"'\x60]+(?<![)\]>.,;:!?]))`;
const OPAQUE_CREDENTIAL = String.raw`(?=[A-Za-z0-9._~+/=-]*[\d_~+/=-])[A-Za-z0-9._~+/=-]{15,}[A-Za-z0-9_~+/=-]`;
const YAML_SECRET_FIELD = String.raw`(?:[A-Za-z_][A-Za-z0-9_]*(?:_PASSWORD|_SECRET|_SECRET_KEY|_KEY_BASE|_SECRET_BASE|_API_KEY)|password|passwd|secret|secret_key|secret_key_base|client_secret|api[_-]?key|subscription[_-]?key|ocp-apim-subscription-key|token|access_token|auth_token|refresh_token|id_token|client_token|hf_token|openai_api_key|anthropic_api_key)`;
const YAML_SECRET_LINE = new RegExp(
  String.raw`^([ \t]*(?:-\s+)?` + YAML_SECRET_FIELD + String.raw`\s*:\s*)(.+)$`,
  "i",
);
const YAML_ENV_SECRET_LINE = new RegExp(
  String.raw`^([ \t]*(?:-\s+)?[A-Z][A-Z0-9_]*(?:_TOKEN|_KEY|_SECRET|_PASSWORD|_API_KEY|_KEY_BASE|_SECRET_BASE)\s*:\s*)(.+)$`,
);
const NON_SECRET_VALUE =
  /^(?:string|str|number|int|integer|float|double|bool|boolean|null|nil|undefined|none|any|object|unknown|void|never|required|optional|true|false|yes|no|\||>|>-|\|-|\$\{.*\}|\{\{.*\}\}|<[^>]+>|\d{1,3})$/i;
const CODE_LIKE_VALUE =
  /(?:[;,]$|^[A-Za-z_$][\w$]*\(|^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*(?:\([^)]*\))?)+(?:\([^)]*\))?[;,]?$)/;
const PROSE_HINT =
  /\b(?:must|should|required|at least|characters?|press|click|enter|see|docs?|header|used by|identifies|supports|authentication|example|placeholder|send email|reset|optional|true|false|null)\b/i;
const CURL_FLAG = String.raw`(?:--(?:proxy-)?user(?:\s+|=)|-u(?:\s+|=)|-u(?=\S)|-[A-Za-z]*[uU](?:\s+|=))`;
const CURL_VALUE = String.raw`(?:"(?=[^"]*:)(?:\\.|[^"\\])*"|'(?=[^']*:)(?:\\.|[^'\\])*'|(?=[^\s]*:)(?:[^\s"']|"[^"]*"|'[^']*')+)`;
const CURL_CREDENTIAL = new RegExp(
  String.raw`((?:^|[\s"'\x60,])` + CURL_FLAG + `)` + CURL_VALUE,
  "gi",
);
const WGET_CREDENTIAL = new RegExp(
  String.raw`((?:^|[\s"'\x60,])--user(?:\s+|=))` + CURL_VALUE,
  "gi",
);
const WGET_PASSWORD = new RegExp(
  String.raw`((?:^|[\s"'\x60,])--password(?:\s+|=))` + QUOTED_OR_BARE,
  "gi",
);
const CURL_COMMAND = /(?:^|[\s;&|(`"'])curl(?=[\s"'\x60]|$)/i;
const WGET_COMMAND = /(?:^|[\s;&|(`"'])wget(?=[\s"'\x60]|$)/i;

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
  [new RegExp(`(${HEADER_START}${X_API_KEY}:\\s*)` + HEADER_START_VALUE, "g"), `$1${REDACTED}`],
  [new RegExp(String.raw`((?<![\w-])` + X_API_KEY + String.raw`:\s*)` + CREDENTIAL, "g"), `$1${REDACTED}`],
  [new RegExp(`(${HEADER_START}${API_KEY}:\\s*)` + HEADER_START_VALUE, "g"), `$1${REDACTED}`],
  [new RegExp(String.raw`((?<![\w-])` + API_KEY + String.raw`:\s*)` + CREDENTIAL, "g"), `$1${REDACTED}`],
  [new RegExp(`(${HEADER_START}${APIM_KEY}:\\s*)` + HEADER_START_VALUE, "g"), `$1${REDACTED}`],
  [new RegExp(String.raw`((?<![\w-])` + APIM_KEY + String.raw`:\s*)` + CREDENTIAL, "g"), `$1${REDACTED}`],
  [new RegExp(String.raw`((?:^|[\s;{"'|\x60]|export\s+)` + SECRET_ENV_KEY + String.raw`\s*=\s*)` + VALUE, "gi"), `$1${REDACTED}`],
  [
    new RegExp(String.raw`((?<![\w-])["']?` + SECRET_FIELD + String.raw`["']?\s*:\s*)(["'])(?:\\.|(?!\2)[^\\])*\2`, "gi"),
    `$1$2${REDACTED}$2`,
  ],
  [
    new RegExp(
      String.raw`((["'\x60])` +
        PAIR_CALL_FIELD +
        String.raw`\2\s*,\s*)(["'\x60])(?:\\.|(?!\3)[^\\])*`,
      "gi",
    ),
    `$1$3${REDACTED}`,
  ],
  [
    new RegExp(
      String.raw`((["'\x60])-{1,2}(?:[A-Za-z]*[uU]|(?:proxy-)?user)\2\s*,\s*)(["'\x60])(?=[^"']*:)(?:\\.|(?!\3)[^\\])*`,
      "gi",
    ),
    `$1$3${REDACTED}`,
  ],
  [
    new RegExp(
      String.raw`((?:^|\s)-H\s+["']?(?:api[_-]?key|ocp-apim-subscription-key|subscription[_-]?key|x-api-key)\s*:\s*)[^\s"']+`,
      "gi",
    ),
    `$1${REDACTED}`,
  ],
  [new RegExp(String.raw`((?:^|\s)--` + SECRET_FLAG + String.raw`)(\s+|=)` + VALUE, "gi"), `$1$2${REDACTED}`],
  [
    new RegExp(String.raw`([?&]` + SECRET_QUERY + "=)(?!\\[redacted\\])" + QUERY_VALUE, "gi"),
    `$1${REDACTED}`,
  ],
  [
    new RegExp(
      String.raw`((?:^|[\s"'\x60])` +
        SECRET_FORM +
        String.raw`\s*=\s*)(?![A-Za-z_$][\w$]*\(|\[redacted\])` +
        QUOTED_OR_BARE,
      "gi",
    ),
    `$1${REDACTED}`,
  ],
  [/(\b[a-z][a-z0-9+.-]*:\/\/[^\s:@/]*:)([^\s]+)(@)/gi, `$1${REDACTED}$3`],
  [/(?<![A-Za-z0-9])(?:sk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,}|hf_(?:[A-Za-z0-9]+_)*[A-Za-z0-9]{16,})/g, REDACTED],
  [/(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9-])gl(?:pat|rt|soat)-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9-])/g, REDACTED],
  [/(?<![A-Za-z0-9])(?:AKIA|ASIA|AIDA|AIPA|AROA|ANPA|ANVA|AGPA)[A-Z0-9]{16}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9-])xox[abposr]-[0-9A-Za-z-]{10,}/g, REDACTED],
  [/(?<![A-Za-z0-9-])xapp-\d-[A-Za-z0-9-]+/g, REDACTED],
  [/(?<![A-Za-z0-9])(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9])pypi-[A-Za-z0-9_-]{30,}(?![A-Za-z0-9_-])/g, REDACTED],
  [/(?<![A-Za-z0-9-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?![A-Za-z0-9-])/g, REDACTED],
  [/(?<![A-Za-z0-9])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9])(?:SK|AC)[0-9a-fA-F]{32}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9])NRAK-[A-Z0-9]{20,}(?![A-Za-z0-9])/gi, REDACTED],
  [/(?<![A-Za-z0-9])gsk_[A-Za-z0-9]{20,}/g, REDACTED],
  [/(?<![A-Za-z0-9])xai-[A-Za-z0-9]{20,}/g, REDACTED],
  [/(?<![A-Za-z0-9])whsec_[A-Za-z0-9]{16,}/g, REDACTED],
  [/(?<![A-Za-z0-9])shp(?:at|ca|pa|ss|ua)_[A-Za-z0-9]{16,}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9])sntry[su]_[A-Za-z0-9_-]{16,}/g, REDACTED],
  [/(?<![A-Za-z0-9])rubygems_[A-Za-z0-9_-]{16,}/g, REDACTED],
  [/(?<![A-Za-z0-9])do[op]_v1_[a-f0-9]{64}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9])hv[sbr]\.[A-Za-z0-9._-]{20,}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9])dapi[0-9a-f]{32,}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9])dp\.pt\.[A-Za-z0-9]{40,}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9])lin_api_[A-Za-z0-9]{30,}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9])\d{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])/g, REDACTED],
  [/(?<![A-Za-z0-9])pplx-[A-Za-z0-9]{32,}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9])sbp_[A-Za-z0-9]{32,}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9])sb_secret_[A-Za-z0-9_-]{22,}(?![A-Za-z0-9_-])/g, REDACTED],
  [/(?<![A-Za-z0-9])sbp_oauth_[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/g, REDACTED],
  [/(?<![A-Za-z0-9])pcsk_[A-Za-z0-9_-]{32,}(?![A-Za-z0-9_-])/g, REDACTED],
  [/(?<![A-Za-z0-9])tgp_v1_[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/g, REDACTED],
  [/(?<![A-Za-z0-9])ntn_[A-Za-z0-9]{40,}(?![A-Za-z0-9])/g, REDACTED],
  [
    /(?<![A-Za-z0-9])secret_(?=[A-Za-z0-9]*[0-9])[A-Za-z0-9]{40,}(?![A-Za-z0-9])/g,
    REDACTED,
  ],
  [/(?<![A-Za-z0-9])ya29\.[A-Za-z0-9._-]{19,}[A-Za-z0-9_-](?![A-Za-z0-9_-])/g, REDACTED],
  [/(?<![A-Za-z0-9])v1\.0-[a-f0-9]{24}-[a-f0-9]{146}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9])cf(?:ut|at)_[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g, REDACTED],
  [
    /(?<![A-Za-z0-9_.-])[MNO][DTjz][A-Za-z0-9]{22,26}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}(?![A-Za-z0-9_-])(?!\.[A-Za-z0-9_-])/g,
    REDACTED,
  ],
  [/(?<![A-Za-z0-9])apify_api_[A-Za-z0-9]{20,}(?![A-Za-z0-9])/g, REDACTED],
  [/(?:https?:\/\/)(?:[\w.-]+\.)?(?:discord(?:app)?\.com\/api\/webhooks|hooks\.slack\.com\/(?:services|workflows))\/[^\s"'<>`]+/gi, REDACTED],
  [
    /^([ \t]*(?:\*\*)?(?:proxy-)?(?:x-(?:[a-z0-9]+-)*(?:token|key|secret|auth|signature)(?:-[a-z0-9]+)*|private-token)(?:\*\*)?[ \t]*:(?:\*\*)?[ \t]*)[^\r\n]+/gim,
    `$1${REDACTED}`,
  ],
  [/^([ \t]*(?:set-)?cookie[ \t]*:[ \t]*)[^\r\n]+/gim, `$1${REDACTED}`],
  [
    /(\bAuthorization\s*:\s*(?:ApiKey|SharedKey|SharedAccessSignature|AWS4-HMAC-SHA256|SSWS|Hawk)\s+)[A-Za-z0-9._~+/-]+/gi,
    `$1${REDACTED}`,
  ],
  [
    new RegExp(String.raw`(\bAuthorization\s*:\s*[A-Za-z][A-Za-z0-9._-]*[ \t]+)` + OPAQUE_CREDENTIAL, "gi"),
    `$1${REDACTED}`,
  ],
  [new RegExp(String.raw`(\b[Bb]earer\s+)` + OPAQUE_CREDENTIAL, "g"), `$1${REDACTED}`],
];

const PEM_BLOCK =
  /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/g;

const shouldRedactYamlValue = (raw: string): boolean => {
  const value = raw.trim();
  if (!value || value === REDACTED) return false;
  if (NON_SECRET_VALUE.test(value) || CODE_LIKE_VALUE.test(value)) return false;
  if (PROSE_HINT.test(value) || /\.\s*$/.test(value)) return false;
  return true;
};

const redactLineStartSecret = (line: string): { line: string; matched: boolean } => {
  const match = YAML_ENV_SECRET_LINE.exec(line) ?? YAML_SECRET_LINE.exec(line);
  if (!match) return { line, matched: false };
  if (!match[2] || !shouldRedactYamlValue(match[2])) return { line, matched: true };
  return { line: `${match[1]}${REDACTED}`, matched: true };
};

const MIDLINE_SECRET_ASSIGN = new RegExp(
  String.raw`((?:^|[\s"'\x60,])` + SECRET_ASSIGN_FIELD + String.raw`\s*:\s*)([^\s"'\x60,;]+)`,
  "gi",
);

const redactMidLineSecret = (line: string): string =>
  line.replace(MIDLINE_SECRET_ASSIGN, (match, prefix: string, value: string) =>
    shouldRedactYamlValue(value) ? `${prefix}${REDACTED}` : match,
  );

const redactCurlCredentials = (line: string, continuedCurl: boolean): string => {
  const segments = line.split(/(\s*(?:&&|\|\||[;|])\s*)/);
  return segments
    .map((segment) => {
      if (CURL_COMMAND.test(segment)) return segment.replace(CURL_CREDENTIAL, `$1${REDACTED}`);
      if (WGET_COMMAND.test(segment))
        return segment
          .replace(WGET_CREDENTIAL, `$1${REDACTED}`)
          .replace(WGET_PASSWORD, `$1${REDACTED}`);
      if (continuedCurl && segment.trim().startsWith("-"))
        return segment.replace(CURL_CREDENTIAL, `$1${REDACTED}`);
      return segment;
    })
    .join("");
};

const redactLine = (line: string, continuedCurl: boolean): string => {
  const curled = redactCurlCredentials(line, continuedCurl);
  const start = redactLineStartSecret(curled);
  const assigned = start.matched ? start.line : redactMidLineSecret(start.line);
  return SECRET_RULES.reduce(
    (text, [pattern, replacement]) => text.replace(pattern, replacement),
    assigned,
  );
};

export const redactSecretLine = (line: string): string => redactLine(line, false);

export const redactSecrets = (content: string): string => {
  let continuedCurl = false;
  return content
    .replace(PEM_BLOCK, REDACTED)
    .split(/(\r?\n)/)
    .map((part, index) => {
      if (index % 2 === 1) return part;
      const redacted = redactLine(part, continuedCurl);
      const continues = /\\\s*$/.test(part);
      const hasCommand = CURL_COMMAND.test(part) || WGET_COMMAND.test(part);
      continuedCurl = continues && (continuedCurl || hasCommand);
      return redacted;
    })
    .join("");
};
