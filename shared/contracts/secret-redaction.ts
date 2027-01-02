const REDACTED = "[redacted]";
const TOKEN = String.raw`[^\s;,"'&]+`;
const HEADER_TOKEN = String.raw`[^\s;,"'\x60]+`;
const CREDENTIAL = String.raw`(?=[^\s;,"'\x60]*[\d=+/A-Z])` + HEADER_TOKEN;
const VALUE = String.raw`(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|` + TOKEN + ")";
const SEP = String.raw`(?:[_-]|%5[Ff]|%2[Dd])`;
const SECRET_ENV_KEY = String.raw`(?:API_KEY|apiKey|Pwd|AccountKey|SharedAccessKey|PASSWORD|PASSWD|PASSPHRASE|SECRET|PGPASSWORD|SSHPASS|REDISCLI_AUTH|[A-Za-z_][A-Za-z0-9_]*(?:_API_KEY|_KEY_BASE|_SECRET_BASE|_TOKEN|_SECRET|_KEY|_PASSWORD|_PASSWD|_PASSPHRASE|_PASS|_PWD|_CREDENTIALS?))`;
const SECRET_FIELD = String.raw`(?:(?:proxy-)?authorization|api[_-]?key|x-api-key|ocp-apim-subscription-key|subscription[_-]?key|auth_token|access_token|refresh_token|id_token|oauth_token|api_token|session_token|token|secret|secret_key|secret_key_base|client_secret|password|passwd|passphrase|private_key|credentials|credential|signing_key|secret_access_key|hf_token|openai_api_key|anthropic_api_key|[A-Za-z_][A-Za-z0-9_]*(?:_SECRET_ACCESS_KEY|_PRIVATE_KEY|_API_TOKEN|_ACCESS_TOKEN|_AUTH_TOKEN|_REFRESH_TOKEN|_SESSION_TOKEN|_ID_TOKEN|_SECRET_KEY|_KEY_BASE|_SECRET_BASE|_API_KEY|_SECRET|_PASSPHRASE))`;
const SECRET_ASSIGN_FIELD = String.raw`(?:[A-Za-z_][A-Za-z0-9_]*(?:_PASSWORD|_SECRET|_SECRET_KEY|_ACCESS_KEY|_PRIVATE_KEY|_MASTER_KEY|_KEY_BASE|_SECRET_BASE|_API_KEY|_ACCESS_TOKEN|_AUTH_TOKEN|_REFRESH_TOKEN|_SESSION_TOKEN|_ID_TOKEN|_API_TOKEN)|password|passwd|secret|secret_key|secret_key_base|client_secret|api[_-]?key|subscription[_-]?key|ocp-apim-subscription-key|token|access_token|auth_token|refresh_token|id_token|client_token|hf_token|openai_api_key|anthropic_api_key)`;
const HYPHEN_HEADER = String.raw`(?:ocp-apim-subscription-key|x-api-key|api-key|subscription-key)`;
const NON_SECRET_HEADER_PREFIX = String.raw`(?!x-(?:request|idempotency|dedupe|sort|cache|tracking|correlation|trace|primary|foreign|partition|routing|shard|storage|index|lookup|group)-)`;
const CUSTOM_SECRET_HEADER_NAME = String.raw`(?:private-token|` + NON_SECRET_HEADER_PREFIX + String.raw`x-(?:[a-z0-9]+-)*(?:token|key|secret|auth|signature)(?:-(?:[0-9]+|v[0-9]+|sha[0-9]+))?)`;
const CURL_SECRET_HEADER_NAME = String.raw`(?:api[_-]?key|ocp-apim-subscription-key|subscription[_-]?key|` + CUSTOM_SECRET_HEADER_NAME + `)`;
const PAIR_HEADER_FIELD = String.raw`(?:(?:proxy-)?authorization|x-api-key|api-key|ocp-apim-subscription-key|subscription[_-]?key)`;
const HEADER_PAIR_FIELD_RE = /^(?:(?:proxy-)?authorization|x-api-key|api-key|ocp-apim-subscription-key|subscription[_-]?key)$/i;
const SECRET_FIELD_RE = new RegExp(String.raw`^` + SECRET_FIELD + `$`, "i");
const PAIR_CALL_SETTER_RE = /^(?:set|append|setItem|add|put|update|write|create|save|setHeader|setRequestHeader|header|with_header)$/i;
const SECRET_QUERY = String.raw`(?:api${SEP}?key|(?:access|auth|hf|refresh|id|oauth|api|session)${SEP}?token|token|key|(?:access|secret|private|client|master|signing)${SEP}key|(?:client${SEP})?secret|password|subscription${SEP}key|sig|signature|(?:openai|anthropic)${SEP}api${SEP}key|X-Amz-(?:Signature|Security-Token|Credential)|X-Goog-(?:Signature|Credential)|session_?id|jsessionid|phpsessid|samlresponse)`;
const SECRET_FORM = String.raw`(?:api[_-]?key|(?:access|refresh|id)_token|client_secret|password)`;
const SECRET_FLAG = String.raw`(?:api-key|apikey|api_token|auth-token|access-token|hf-token|token|secret|client-secret|password)`;
const caseless = (word: string): string =>
  [...word].map((c) => (/[a-z]/i.test(c) ? `[${c.toUpperCase()}${c.toLowerCase()}]` : c)).join("");
const AUTH_SCHEME = `(?:${["basic", "token", "bot"].map(caseless).join("|")})`;
const AUTHORIZATION = caseless("authorization");
const X_API_KEY = caseless("x-api-key");
const API_KEY = caseless("api-key");
const APIM_KEY = caseless("ocp-apim-subscription-key");
const PROXY_AUTHORIZATION = caseless("proxy-authorization");
const HEADER_START = String.raw`(?:^|["'\x60])\s*`;
const HEADER_START_VALUE = HEADER_TOKEN + String.raw`(?=\s*(?:$|["'\x60;,]))`;
const QUERY_VALUE = String.raw`[^&\s#"'\x60]*(?<![)\]>.,;:!?])`;
const QUOTED_OR_BARE = String.raw`(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^&\s#"'\x60]+(?<![)\]>.,;:!?]))`;
const OPAQUE_CREDENTIAL = String.raw`(?=[A-Za-z0-9._~+/=-]*[\d_~+/=-])[A-Za-z0-9._~+/=-]{15,}[A-Za-z0-9_~+/=-]`;
const YAML_SECRET_FIELD = String.raw`(?:[A-Za-z_][A-Za-z0-9_]*(?:_PASSWORD|_SECRET|_SECRET_KEY|_KEY_BASE|_SECRET_BASE|_API_KEY)|password|passwd|passphrase|secret|secret_key|secret_key_base|client_secret|private_key|api[_-]?key|subscription[_-]?key|ocp-apim-subscription-key|token|access_token|auth_token|refresh_token|id_token|client_token|github_token|hf_token|openai_api_key|anthropic_api_key)`;
const YAML_SECRET_LINE = new RegExp(
  String.raw`^([ \t]*(?:-\s+)?` + YAML_SECRET_FIELD + String.raw`\s*:\s*)(.+)$`,
  "i",
);
const YAML_ENV_SECRET_LINE = new RegExp(
  String.raw`^([ \t]*(?:-\s+)?[A-Z][A-Z0-9_]*(?:_TOKEN|_KEY|_SECRET|_PASSWORD|_API_KEY|_KEY_BASE|_SECRET_BASE)\s*:\s*)(.+)$`,
);
const YAML_BLOCK_FIELD = String.raw`(?:` + YAML_SECRET_FIELD + String.raw`|[A-Z][A-Z0-9_]*(?:_TOKEN|_KEY|_SECRET|_PASSWORD|_API_KEY|_KEY_BASE|_SECRET_BASE))`;
const YAML_BLOCK_OPEN = new RegExp(
  String.raw`^([ \t]*(?:-\s+)?` + YAML_BLOCK_FIELD + String.raw`\s*:\s*)([|>][+-]?[0-9]?)\s*(?:#.*)?$`,
  "i",
);
const blockScalarIndent = (line: string): number | null => {
  const match = YAML_BLOCK_OPEN.exec(line);
  if (!match) return null;
  return (match[1] ?? "").match(/^[ \t]*/)?.[0].length ?? 0;
};
const TYPE_VALUE =
  /^(?:string|str|number|int|integer|float|double|bool|boolean|null|nil|undefined|none|any|object|unknown|void|never|required|optional|true|false|yes|no|\||>|>-|\|-|\$\{.*\}|\{\{.*\}\}|<[^>]+>)\s*[;,]?$/i;
const CODE_LIKE_VALUE =
  /^(?:(?:await\s+)?(?:[A-Za-z_$][\w$]*\.[A-Za-z_$][\w$]*(?:\([^)]*\))?(?:\.[A-Za-z_$][\w$]*(?:\([^)]*\))?)*\([^)]*\)|await\s+[A-Za-z_$][\w$]*\([^)]*\)|[a-z_$][\w$]*[A-Z][\w$]*\([^)]*\))(?:\.[A-Za-z_$][\w$]*(?:\([^)]*\))?)*\s*[;,]?)$/;
const PROSE_VALUE =
  /^(?:must(?=\s|$)|should(?=\s|$)|enter\s.*\sthen\b|header(?=\s|$)|at least\b|used by\b|see\s+docs?\b|press(?=\s|$)|click(?=\s|$)|required(?=\s|$)|\d+\s+characters?\b)/i;
const PROSE_TAIL = /^(?:is|are|was|were)\s+(?:documented|described|listed|shown)\b/i;
const PROSE_SEE_DOCS = /^see\s+docs?\b/i;
const PROSE_NOUN =
  /^(?:field|value|header|name|label|key|token|secret|password|passphrase|option|property|setting|entry|item|input|parameter|argument|string|text|prompt|placeholder|variable|flag|identifier|id|url|endpoint)$/i;
const SNAKE_IDENT = /^[a-z]+(?:_[a-z]+)+$/;
const SHORT_IDENT = /^[a-z]{1,3}$/;
const CAMEL_IDENT = /^[a-z]+(?:[A-Z][a-z0-9]*)+$/;
const CODE_LINE = /[{}]|=>|\b(?:const|let|var|function|return|class|import|export)\b/;
const CONFIG_KEY_FIELD = /(?:^|_)(?:num|count|max|min|size|limit)(?:_|$)/;
const NON_SECRET_KEY_FIELD = /(?:^|_)(?:sort|primary|foreign|cache|partition|group|index|lookup|map|routing|shard|storage|idempotency)_key$/;
const isNonSecretKeyField = (field: string): boolean =>
  CONFIG_KEY_FIELD.test(field) || NON_SECRET_KEY_FIELD.test(field);
const CURL_FLAG = String.raw`(?:--(?:proxy-)?user(?:\s+|=)|-u(?:\s+|=)|-u(?=\S)|-[A-Za-z]*[uU](?:\s+|=))`;
const CURL_VALUE = String.raw`(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(?:[^\s"';|&{}\[\]\\,]|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\\.)+)`;
const CURL_CREDENTIAL = new RegExp(
  String.raw`((?:^|[\s"'\x60,])` + CURL_FLAG + `)(` + CURL_VALUE + `)`,
  "gi",
);
const WGET_CREDENTIAL = new RegExp(
  String.raw`((?:^|[\s"'\x60,])--user(?:\s+|=))(` + CURL_VALUE + `)`,
  "gi",
);
const WGET_PASSWORD = new RegExp(
  String.raw`((?:^|[\s"'\x60,])--(?:(?:http|ftp|proxy)-)?password(?:\s+|=))` + QUOTED_OR_BARE,
  "gi",
);
const CURL_COMMAND = /(?:^|[\s;&|(`"'])(?:(?:[A-Za-z]:)?[./~\\][^\s"'(;&|]*[\\/])?curl(?:\.exe)?(?=[\s"'\x60]|$)/i;
const WGET_COMMAND = /(?:^|[\s;&|(`"'])(?:(?:[A-Za-z]:)?[./~\\][^\s"'(;&|]*[\\/])?wget(?:\.exe)?(?=[\s"'\x60]|$)/i;
const JSON_ARRAY = /\[[^\[\]\r\n]*\]/g;
const JSON_STRING = /(["'])((?:\\.|(?!\1)[^\\])*)\1/g;
const JSON_PAIR = /(["'])(--?[A-Za-z-]+)\1(\s*,\s*)(["'])((?:\\.|(?!\4)[^\\])*)\4/g;
const unquoteJson = (raw: string): string => raw.replace(/\\(["'\\])/g, "$1");
const commandInJsonArray = (arrayText: string): string | null => {
  for (const match of arrayText.matchAll(JSON_STRING)) {
    const value = unquoteJson(match[2] ?? "").trim();
    const base = value.split(/[\\/]/).pop()?.toLowerCase() ?? "";
    if (base === "curl" || base === "curl.exe") return "curl";
    if (base === "wget" || base === "wget.exe") return "wget";
  }
  return null;
};
const redactJsonArray = (arrayText: string, command: string): string =>
  arrayText.replace(
    JSON_PAIR,
    (match, flagQuote: string, flag: string, sep: string, valueQuote: string, value: string) => {
      const lower = flag.toLowerCase();
      const curlUser = command === "curl" && ["-u", "-U", "--user", "--proxy-user"].includes(lower);
      const wgetCred =
        command === "wget" &&
        ["--user", "--password", "--http-password", "--ftp-password", "--proxy-password"].includes(lower);
      if (!curlUser && !wgetCred) return match;
      if (curlUser && !unquoteJson(value).includes(":")) return match;
      return `${flagQuote}${flag}${flagQuote}${sep}${valueQuote}${REDACTED}${valueQuote}`;
    },
  );
const redactJsonArgv = (line: string): string =>
  line.replace(JSON_ARRAY, (arrayText) => {
    const command = commandInJsonArray(arrayText);
    return command ? redactJsonArray(arrayText, command) : arrayText;
  });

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
  [new RegExp(`(${HEADER_START}${PROXY_AUTHORIZATION}:\\s*)` + HEADER_START_VALUE, "g"), `$1${REDACTED}`],
  [
    new RegExp(
      String.raw`((?<![\w-])` + PROXY_AUTHORIZATION + String.raw`:\s*)` + HEADER_TOKEN + String.raw`(?=\s*(?:$|["'\x60;,#]))`,
      "g",
    ),
    `$1${REDACTED}`,
  ],
  [
    new RegExp(
      String.raw`((?:^|[\s;{"'|\x60\[]|\$env:|export\s+)(?:` +
        SECRET_ENV_KEY +
        `|` +
        HYPHEN_HEADER +
        String.raw`)\s*=\s*)(?![A-Za-z_$][\w$]*\(|\[redacted\])` +
        VALUE,
      "gi",
    ),
    `$1${REDACTED}`,
  ],
  [
    new RegExp(String.raw`((?<![\w-])["']?` + SECRET_FIELD + String.raw`["']?\s*:\s*)(["'])(?:\\.|(?!\2)[^\\])*\2`, "gi"),
    `$1$2${REDACTED}$2`,
  ],
  [
    new RegExp(
      String.raw`((["'])` + HYPHEN_HEADER + String.raw`\2\s*(?:\]\s*)?=\s*)(["'])(?:\\.|(?!\3)[^\\])*\3`,
      "gi",
    ),
    `$1$3${REDACTED}$3`,
  ],
  [
    new RegExp(
      String.raw`((["'])` + HYPHEN_HEADER + String.raw`\2\s*(?:\]\s*)?=\s*)(?![A-Za-z_$][\w$]*\(|\[redacted\])` + TOKEN,
      "gi",
    ),
    `$1${REDACTED}`,
  ],
  [
    new RegExp(
      String.raw`((?:^|\s)-H\s+["']?` + CURL_SECRET_HEADER_NAME + String.raw`\s*:\s*)[^\s"']+`,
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
  [/(\b[a-z][a-z0-9+.-]{0,20}:\/\/[^\s:@/]*:)([^\s]+)(@)/gi, `$1${REDACTED}$3`],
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
  [/(?<![A-Za-z0-9])dp\.(?:pt|st|sa|ct)\.[A-Za-z0-9]{40,}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9])lin_api_[A-Za-z0-9]{30,}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9])r8_[A-Za-z0-9]{30,}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9])figd_[A-Za-z0-9_-]{30,}(?![A-Za-z0-9_-])/g, REDACTED],
  [/(?<![A-Za-z0-9])atlasv1\.[A-Za-z0-9._-]{40,}(?![A-Za-z0-9._-])/g, REDACTED],
  [/(?<![A-Za-z0-9])pul-[a-f0-9]{40}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9])xkeysib-[a-f0-9]{64}-[A-Za-z0-9]{16}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9])tskey-(?:auth|api|client)-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g, REDACTED],
  [/(?<![A-Za-z0-9])AGE-SECRET-KEY-1[0-9A-Z]{50,}(?![A-Za-z0-9])/g, REDACTED],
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
  [/(?<![A-Za-z0-9])dckr_pat_[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g, REDACTED],
  [/(?<![A-Za-z0-9])nfp_[A-Za-z0-9]{20,}(?![A-Za-z0-9])/g, REDACTED],
  [/(?<![A-Za-z0-9])GOCSPX-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g, REDACTED],
  [/(?<![A-Za-z0-9])sq0(?:atp|csp)-[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/g, REDACTED],
  [/(?:https?:\/\/)(?:[\w.-]+\.)?(?:discord(?:app)?\.com\/api\/webhooks|hooks\.slack\.com\/(?:services|workflows))\/[^\s"'<>`]+/gi, REDACTED],
  [
    new RegExp(
      String.raw`^([ \t]*(?:\*\*)?(?:proxy-)?` + CUSTOM_SECRET_HEADER_NAME + String.raw`(?:\*\*)?[ \t]*:(?:\*\*)?[ \t]*)[^\r\n]+`,
      "gim",
    ),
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

const shouldRedactYamlValue = (raw: string, field: string, line: string, midLine: boolean): boolean => {
  const value = raw.trim();
  if (!value || value === REDACTED) return false;
  const candidate = value.replace(/\s+#.*$/, "").trim();
  if (!candidate) return false;
  const proseLine = line.replace(/\s+#.*$/, "").trim();
  const tail = proseLine.slice(Math.max(0, proseLine.lastIndexOf(candidate)));
  if (TYPE_VALUE.test(candidate) || CODE_LIKE_VALUE.test(candidate)) return false;
  if (/^[a-z][A-Za-z]*(?:\.[a-z][A-Za-z]*)+[;,]?$/.test(candidate)) return false;
  if (PROSE_VALUE.test(candidate) || PROSE_SEE_DOCS.test(tail)) return false;
  if (PROSE_NOUN.test(candidate) && PROSE_TAIL.test(tail.slice(candidate.length).trim())) return false;
  if (/^\d+$/.test(candidate) && (CONFIG_KEY_FIELD.test(field) || /^(?:token|key)$/.test(field))) return false;
  if ((SNAKE_IDENT.test(candidate) || SHORT_IDENT.test(candidate)) && isNonSecretKeyField(field)) return false;
  if (midLine && CAMEL_IDENT.test(candidate) && CODE_LINE.test(line)) return false;
  return true;
};

const yamlFieldName = (prefix: string): string =>
  (prefix
    .replace(/^[ \t]*(?:-\s+)?/, "")
    .split(":")[0] ?? "")
    .trim()
    .toLowerCase();

const redactLineStartSecret = (line: string): { line: string; matched: boolean } => {
  const match = YAML_ENV_SECRET_LINE.exec(line) ?? YAML_SECRET_LINE.exec(line);
  if (!match) return { line, matched: false };
  const prefix = match[1] ?? "";
  const value = match[2] ?? "";
  const field = yamlFieldName(prefix);
  if (!value || !shouldRedactYamlValue(value, field, line, false)) return { line, matched: true };
  return { line: `${prefix}${REDACTED}`, matched: true };
};

const MIDLINE_SECRET_ASSIGN = new RegExp(
  String.raw`((?:^|[\s"'\x60,])` +
    SECRET_ASSIGN_FIELD +
    String.raw`\s*:\s*)([^\s"'\x60,;]+)`,
  "gi",
);

const redactMidLineSecret = (line: string): string =>
  line.replace(MIDLINE_SECRET_ASSIGN, (match, prefix: string, value: string) =>
    shouldRedactYamlValue(value, yamlFieldName(prefix), line, true) ? `${prefix}${REDACTED}` : match,
  );

const splitCommandSegments = (line: string): string[] => {
  const segments: string[] = [];
  let start = 0;
  let quote = "";
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === "\\" && quote !== "'") {
        i++;
        continue;
      }
      if (c === quote) quote = "";
      continue;
    }
    if (c === '"' || c === "'" || c === "\x60") {
      quote = c;
      continue;
    }
    if (c === "\\") {
      i++;
      continue;
    }
    const pair = line.slice(i, i + 2);
    let sepLen = 0;
    if (c === ";") sepLen = 1;
    else if (pair === "&&" || pair === "||") sepLen = 2;
    else if (c === "|" || c === "&") {
      const spacedBefore = i === 0 || /\s/.test(line.charAt(i - 1));
      const spacedAfter = i + 1 >= line.length || /\s/.test(line.charAt(i + 1));
      if (spacedBefore && spacedAfter) sepLen = 1;
    }
    if (sepLen) {
      const sepEnd = i + sepLen;
      const spaces = line.slice(sepEnd).match(/^\s*/)?.[0].length ?? 0;
      const end = sepEnd + spaces;
      segments.push(line.slice(start, end));
      start = end;
      i = end - 1;
    }
  }
  if (start < line.length) segments.push(line.slice(start));
  return segments;
};

const NON_CONTINUATION_COMMAND =
  /^(?:echo|printf|cat|grep|egrep|fgrep|sed|awk|sort|uniq|head|tail|tee|docker|podman|git|python|python3|node|bun|npm|npx|ls|cp|mv|rm|mkdir|touch|chmod|chown|export|set|unset|source)$/i;
const looksLikeCurlContinuation = (segment: string): boolean => {
  const first = segment.trim().split(/\s/)[0] ?? "";
  if (!first) return false;
  if (!/^[A-Za-z_][\w-]*$/.test(first)) return true;
  return /^localhost$/i.test(first) || !NON_CONTINUATION_COMMAND.test(first);
};

const redactCredentialValue = (match: string, prefix: string, value: string): string =>
  value.includes(":") ? `${prefix}${REDACTED}` : match;

const redactCurlSegment = (segment: string): string => {
  const found = CURL_COMMAND.exec(segment);
  if (!found) return segment;
  const tail = segment.slice(found.index).replace(CURL_CREDENTIAL, redactCredentialValue);
  return segment.slice(0, found.index) + tail;
};

const redactWgetSegment = (segment: string): string => {
  const found = WGET_COMMAND.exec(segment);
  if (!found) return segment;
  const tail = segment
    .slice(found.index)
    .replace(WGET_CREDENTIAL, redactCredentialValue)
    .replace(WGET_PASSWORD, (_match, prefix: string) => `${prefix}${REDACTED}`);
  return segment.slice(0, found.index) + tail;
};

const redactContinuationSegment = (segment: string): string =>
  segment
    .replace(CURL_CREDENTIAL, redactCredentialValue)
    .replace(WGET_CREDENTIAL, redactCredentialValue)
    .replace(WGET_PASSWORD, (_match, prefix: string) => `${prefix}${REDACTED}`);

const redactCurlCredentials = (line: string, continuedCurl: boolean): string =>
  splitCommandSegments(redactJsonArgv(line))
    .map((segment) => {
      if (
        continuedCurl &&
        looksLikeCurlContinuation(segment) &&
        !CURL_COMMAND.test(segment) &&
        !WGET_COMMAND.test(segment)
      )
        return redactContinuationSegment(segment);
      if (CURL_COMMAND.test(segment)) return redactCurlSegment(segment);
      if (WGET_COMMAND.test(segment)) return redactWgetSegment(segment);
      return segment;
    })
    .join("");

const QUOTED_PAIR = /(["'\x60])([A-Za-z0-9_-]+)\1(\s*,\s*)(["'\x60])((?:\\.|(?!\4)[^\\])*)\4/gi;
const SETTER_LOOKBEHIND = 256;
const isSetterIdentifierChar = (char: string): boolean => /[A-Za-z0-9_$]/.test(char);
const isWhitespace = (char: string): boolean => /\s/.test(char);
const setterCallBefore = (text: string, offset: number): string => {
  const floor = Math.max(0, offset - SETTER_LOOKBEHIND);
  let i = offset - 1;
  while (i >= floor && isWhitespace(text[i] ?? "")) i--;
  if (i < floor || text[i] !== "(") return "";
  i--;
  while (i >= floor && isWhitespace(text[i] ?? "")) i--;
  if (i >= floor && text[i] === ">") {
    let j = i - 1;
    let depth = 1;
    while (j >= floor && depth > 0) {
      const char = text[j];
      if (char === ">") depth++;
      else if (char === "<") depth--;
      j--;
    }
    if (depth !== 0) return "";
    i = j;
  }
  if (i > floor && text[i] === "." && text[i - 1] === "?") i -= 2;
  while (i >= floor && isWhitespace(text[i] ?? "")) i--;
  const end = i + 1;
  while (i >= floor && isSetterIdentifierChar(text[i] ?? "")) i--;
  return text.slice(i + 1, end);
};
const HEADER_ARRAY_PAIR = new RegExp(
  String.raw`(\[\s*)(["'\x60])(` +
    PAIR_HEADER_FIELD +
    String.raw`)\2(\s*,\s*)(["'\x60])((?:\\.|(?!\5)[^\\])*)\5`,
  "gi",
);

const redactSecretSetterPairs = (line: string): string => {
  const withCalls = line.replace(
    QUOTED_PAIR,
    (match, quote: string, field: string, sep: string, valueQuote: string, value: string, offset: number, whole: string) => {
      const setter = setterCallBefore(whole, offset);
      if (!PAIR_CALL_SETTER_RE.test(setter)) return match;
      if (!SECRET_FIELD_RE.test(field) && !HEADER_PAIR_FIELD_RE.test(field)) return match;
      if (value.toLowerCase() === field.toLowerCase()) return match;
      return `${quote}${field}${quote}${sep}${valueQuote}${REDACTED}${valueQuote}`;
    },
  );
  return withCalls.replace(
    HEADER_ARRAY_PAIR,
    (match, bracket: string, quote: string, field: string, sep: string, valueQuote: string, value: string) =>
      value.toLowerCase() === field.toLowerCase()
        ? match
        : `${bracket}${quote}${field}${quote}${sep}${valueQuote}${REDACTED}${valueQuote}`,
  );
};

const BARE_SEGMENT = String.raw`[^\s;,"'\x60(){}[\]:]+`;
const BARE_HEADER_TOKEN = BARE_SEGMENT + String.raw`(?::` + BARE_SEGMENT + String.raw`){0,8}`;
const BARE_AUTH_SCHEME =
  /^(?:bearer|basic|token|bot|digest|negotiate|ntlm|none|required|apikey|sharedkey|sharedaccesssignature|aws4-hmac-sha256|ssws|hawk)$/i;
const BARE_AUTHORIZATION_RULE = new RegExp(
  String.raw`((?<![\w-])` +
    AUTHORIZATION +
    String.raw`\s*:\s*)(` +
    BARE_HEADER_TOKEN +
    String.raw`)(?=\s*(?:$|["'\x60;,#)}\]]))`,
  "g",
);
const isObjectLiteralPosition = (line: string, offset: number): boolean => {
  let i = offset - 1;
  while (i >= 0 && (line[i] === " " || line[i] === "\t")) i--;
  return i < 0 || line[i] === "{" || line[i] === ",";
};
const shouldRedactBareAuthorization = (
  raw: string,
  line: string,
  offset: number,
  isHeading: boolean,
  lineHasCode: boolean,
): boolean => {
  const value = raw.trim();
  if (!value || value === REDACTED) return false;
  if (value.length > 512) return true;
  if (TYPE_VALUE.test(value) || CODE_LIKE_VALUE.test(value)) return false;
  if (/^[a-z][A-Za-z]*(?:\.[a-z][A-Za-z]*)+[;,]?$/.test(value)) return false;
  if (PROSE_VALUE.test(value) || PROSE_SEE_DOCS.test(value)) return false;
  if (BARE_AUTH_SCHEME.test(value)) return false;
  if (/^[a-z]+$/.test(value)) {
    const before = line.slice(Math.max(0, offset - 128), offset).trimEnd();
    if (isHeading || /[.!?]$/.test(before) || /^[A-Za-z][A-Za-z ,.'-]*:?$/.test(before)) return false;
  }
  if (
    CAMEL_IDENT.test(value) &&
    !/\d/.test(value) &&
    lineHasCode &&
    isObjectLiteralPosition(line, offset)
  )
    return false;
  return true;
};
const redactBareAuthorization = (line: string): string => {
  const isHeading = /^[ \t]*#{1,6}[ \t]/.test(line);
  const lineHasCode = CODE_LINE.test(line);
  return line.replace(
    BARE_AUTHORIZATION_RULE,
    (match, prefix: string, value: string, offset: number, whole: string) => {
      if (!shouldRedactBareAuthorization(value, whole, offset, isHeading, lineHasCode)) return match;
      return `${prefix}${REDACTED}`;
    },
  );
};

const SHORT_PREFIX_CANDIDATE =
  /(?<![A-Za-z0-9])(?:ops_[A-Za-z0-9_-]+|re_[A-Za-z0-9]+|glc_[A-Za-z0-9_+/=-]+|key-[a-f0-9]+|LTAI[A-Za-z0-9]+|1\/\/[A-Za-z0-9_-]+)(?![A-Za-z0-9_-])/g;
const hasDigit = (value: string): boolean => /[0-9]/.test(value);
const hasUpper = (value: string): boolean => /[A-Z]/.test(value);
const isShortPrefixSecret = (candidate: string): boolean => {
  if (candidate.startsWith("ops_")) {
    const body = candidate.slice(4);
    return body.length >= 40 && hasDigit(body) && (hasUpper(body) || !body.includes("_"));
  }
  if (candidate.startsWith("re_")) {
    const body = candidate.slice(3);
    return body.length >= 32 && hasDigit(body);
  }
  if (candidate.startsWith("glc_")) {
    const body = candidate.slice(4);
    return body.length >= 32 && hasDigit(body) && (hasUpper(body) || !body.includes("_"));
  }
  if (candidate.startsWith("key-")) {
    const body = candidate.slice(4);
    return body.length === 32 && /[a-f]/.test(body) && hasDigit(body);
  }
  if (candidate.startsWith("LTAI")) {
    const body = candidate.slice(4);
    return body.length >= 16 && body.length <= 24 && hasDigit(body) && hasUpper(body);
  }
  if (candidate.startsWith("1//")) {
    const body = candidate.slice(3);
    return body.startsWith("0") && body.length >= 35 && hasDigit(body);
  }
  return false;
};
const redactShortPrefixTokens = (line: string): string =>
  line.replace(SHORT_PREFIX_CANDIDATE, (candidate) =>
    isShortPrefixSecret(candidate) ? REDACTED : candidate,
  );

const CLI_PASSWORD_COMMAND =
  /(?:^|[\s;&|(\x60"'])(?:(sshpass|redis-cli|mysql|mysqldump|mariadb|mysqladmin)\b|(?:docker|podman|buildah|skopeo)\s+login\b)/i;
const CLI_TOKEN = /"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\S+|\s+/g;
const redactCliToken = (
  kind: string,
  token: string,
): { token: string; redactNext: boolean } => {
  if (/^\s+$/.test(token)) return { token, redactNext: false };
  if (kind === "sshpass") {
    if (token === "-p") return { token, redactNext: true };
    if (token.startsWith("-p=") && token.length > 3) return { token: `-p=${REDACTED}`, redactNext: false };
    if (token.startsWith("-p") && token.length > 2 && !token.startsWith("--"))
      return { token: `-p${REDACTED}`, redactNext: false };
  }
  if (kind === "redis") {
    if (token === "-a" || token === "--pass") return { token, redactNext: true };
    if (token.startsWith("--pass=")) return { token: `--pass=${REDACTED}`, redactNext: false };
    if (token.startsWith("-a") && token.length > 2 && !token.startsWith("--"))
      return { token: `-a${REDACTED}`, redactNext: false };
  }
  if (kind === "login") {
    if (token === "-p" || token === "--password") return { token, redactNext: true };
    if (token.startsWith("--password=")) return { token: `--password=${REDACTED}`, redactNext: false };
    if (token.startsWith("-p") && token.length > 2 && !token.startsWith("--"))
      return { token: `-p${REDACTED}`, redactNext: false };
  }
  if (kind === "mysql") {
    if (token.startsWith("-p=") && token.length > 3) return { token: `-p=${REDACTED}`, redactNext: false };
    if (token.startsWith("-p") && token.length > 2 && !token.startsWith("--"))
      return { token: `-p${REDACTED}`, redactNext: false };
  }
  return { token, redactNext: false };
};
const redactCliPasswordSegment = (segment: string): string => {
  const command = CLI_PASSWORD_COMMAND.exec(segment);
  if (!command) return segment;
  const rawKind = (command[1] ?? "").toLowerCase();
  const kind =
    rawKind === "sshpass" ? "sshpass" : rawKind === "redis-cli" ? "redis" : rawKind ? "mysql" : "login";
  const tailStart = command.index + command[0].length;
  const tail = segment.slice(tailStart);
  let pending = false;
  const redactedTail = tail.replace(CLI_TOKEN, (token) => {
    if (pending) {
      if (/^\s+$/.test(token)) return token;
      pending = false;
      return REDACTED;
    }
    const result = redactCliToken(kind, token);
    pending = result.redactNext;
    return result.token;
  });
  return segment.slice(0, tailStart) + redactedTail;
};
const redactCliPasswordFlags = (line: string): string =>
  splitCommandSegments(line).map(redactCliPasswordSegment).join("");

const redactLine = (line: string, continuedCurl: boolean): string => {
  const curled = redactCurlCredentials(line, continuedCurl);
  const flagged = redactCliPasswordFlags(curled);
  const paired = redactSecretSetterPairs(flagged);
  const start = redactLineStartSecret(paired);
  const assigned = start.matched ? start.line : redactMidLineSecret(start.line);
  const authorized = redactBareAuthorization(assigned);
  const prefixed = redactShortPrefixTokens(authorized);
  return SECRET_RULES.reduce(
    (text, [pattern, replacement]) => text.replace(pattern, replacement),
    prefixed,
  );
};

const CONTINUATION_CREDENTIAL_FLAG =
  /(?:^|\s)(--(?:proxy-)?user|-u|--(?:http|ftp|proxy)-password|--password)\s*$/;
const CREDENTIAL_USER_FLAG = /^(?:-u|--(?:proxy-)?user)$/;
const credentialFlagAtEnd = (line: string): string | null =>
  CONTINUATION_CREDENTIAL_FLAG.exec(line.replace(/\\\s*$/, "").trimEnd())?.[1] ?? null;
const redactPendingCredential = (line: string, flag: string): string => {
  const match = /^(\s*)(\S+)([\s\S]*)$/.exec(line);
  if (!match) return line;
  const token = match[2] ?? "";
  if (CREDENTIAL_USER_FLAG.test(flag) && !token.includes(":")) return line;
  return `${match[1] ?? ""}${REDACTED}${match[3] ?? ""}`;
};

export const redactSecretLine = (line: string): string => redactLine(line, false);

export const redactSecrets = (content: string): string => {
  let continuedCurl = false;
  let pendingFlag: string | null = null;
  let blockIndent: number | null = null;
  return content
    .replace(PEM_BLOCK, REDACTED)
    .split(/(\r?\n)/)
    .map((part, index) => {
      if (index % 2 === 1) return part;
      if (blockIndent !== null) {
        if (!part.trim()) return part;
        const indent = part.match(/^[ \t]*/)?.[0].length ?? 0;
        if (indent > blockIndent) return `${part.slice(0, indent)}${REDACTED}`;
        blockIndent = null;
      }
      const prepared = pendingFlag ? redactPendingCredential(part, pendingFlag) : part;
      const redacted = redactLine(prepared, continuedCurl);
      const opened = blockScalarIndent(redacted);
      if (opened !== null) {
        blockIndent = opened;
        continuedCurl = false;
        pendingFlag = null;
        return redacted;
      }
      const continues = /\\\s*$/.test(part);
      const hasCommand = CURL_COMMAND.test(part) || WGET_COMMAND.test(part);
      continuedCurl = continues && (continuedCurl || hasCommand);
      pendingFlag = continues ? credentialFlagAtEnd(part) : null;
      return redacted;
    })
    .join("");
};
