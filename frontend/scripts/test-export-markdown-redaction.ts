import assert from "node:assert/strict";
import test from "node:test";

import type { ChatMessage } from "../src/features/agent/messages/types";
import {
  exportFilenameFromTitle,
  sessionToMarkdown,
} from "../src/features/agent/messages/export-markdown";

const user = (text: string): ChatMessage => ({ id: "u", role: "user", text });
const assistant = (text: string): ChatMessage => ({
  id: "a",
  role: "assistant",
  text: "",
  blocks: [{ kind: "text", id: "t", text }],
});

const exported = (...messages: ChatMessage[]) => sessionToMarkdown(messages, "Secrets");
const join = (...parts: string[]): string => parts.join("");

test("redacts OpenAI/Anthropic style sk- keys", () => {
  const md = exported(
    user("my key is sk-proj-AbCdEf0123456789XyZ_abc ok"),
    assistant("use sk-ant-api03-ZZZZZZZZZZZZZZZZZZZZ"),
  );
  assert.doesNotMatch(md, /sk-proj-AbCdEf|sk-ant-api03-ZZZZ/);
  assert.match(md, /my key is \[redacted\] ok/);
});

test("redacts Hugging Face hf_ tokens", () => {
  const md = exported(user("token hf_abcdefghijklmnopqrstuvwxyz0123 here"));
  assert.doesNotMatch(md, /hf_abcdefghijklmnop/);
  assert.match(md, /token \[redacted\] here/);
});

test("redacts bearer authorization headers", () => {
  const md = exported(assistant("curl -H 'Authorization: Bearer abc.def.ghi' http://x"));
  assert.doesNotMatch(md, /abc\.def\.ghi/);
  assert.match(md, /Authorization: Bearer \[redacted\]/);
});

test("redacts URL query tokens", () => {
  const md = exported(user("open https://h.example/v1?model=m&api_key=s3cr3tvalue&token=t0k#frag"));
  assert.doesNotMatch(md, /s3cr3tvalue|t0k#/);
  assert.match(md, /model=m&api_key=\[redacted\]&token=\[redacted\]#frag/);
});

test("redacts secrets in the session title", () => {
  assert.doesNotMatch(
    sessionToMarkdown([user("hi")], "HF_TOKEN=hf_abcdefghijklmnopqrstuvwxyz"),
    /hf_abcdef/,
  );
});

test("leaves ordinary text untouched", () => {
  const text = "Ask for skeleton keys, port 8080, path /models/hf_cache, and tokens/sec 42.";
  assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
});

test("redacts secrets in the export filename", () => {
  assert.doesNotMatch(
    exportFilenameFromTitle("HF_TOKEN=hf_abcdefghijklmnopqrstuvwxyz"),
    /abcdefghij/,
  );
});

test("redacts JSON bearer values, quoted flag values and underscore-wrapped tokens", () => {
  const md = exported(
    user('{"Authorization":"Bearer opaque-credential"}'),
    user('curl --api-key="opaque-credential" http://x'),
    user("__hf_abcdefghijklmnopqrstuvwxyz__"),
  );
  assert.doesNotMatch(md, /opaque-credential|hf_abcdefghij/);
});

test("redacts encoded query names and keeps closing Markdown syntax", () => {
  const md = exported(
    user(
      "see ?access%5Ftoken=opaque-credential and [docs](https://example.test?token=placeholder)",
    ),
  );
  assert.doesNotMatch(md, /opaque-credential|placeholder/);
  assert.match(md, /\(https:\/\/example\.test\?token=\[redacted\]\)/);
});

test("redacts whole quoted secret fields only", () => {
  const md = exported(user(`{"password":"pre'post-credential","reset_password":"Send email"}`));
  assert.doesNotMatch(md, /post-credential/);
  assert.match(md, /"reset_password":"Send email"/);
});

test("redacts JSON Authorization values regardless of scheme case", () => {
  const md = exported(
    user('{"Authorization":"bearer opaque-credential"}'),
    user('{"Authorization":"Bearer abc123"}'),
  );
  assert.doesNotMatch(md, /opaque-credential|abc123/);
  assert.doesNotMatch(
    exportFilenameFromTitle('{"Authorization":"bearer opaque-credential"}'),
    /opaque/,
  );
});

test("redacts query values containing an interior closing paren", () => {
  assert.doesNotMatch(
    exported(user("https://example.test?token=abc)rest-credential")),
    /rest-credential/,
  );
});

test("redacts quoted flag values containing escaped quotes", () => {
  assert.doesNotMatch(
    exported(user('curl --password="part\\"rest-credential"')),
    /rest-credential/,
  );
});

test("leaves prose mentioning Bearer credentials untouched", () => {
  const text = "Bearer credentials are required.";
  assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
});

test("redacts quoted Bearer call arguments", () => {
  assert.doesNotMatch(
    exported(assistant('headers.set("Authorization", "Bearer opaque-credential")')),
    /opaque-credential/,
  );
});

test("keeps sentence punctuation after a redacted link", () => {
  assert.match(
    exported(user("See [docs](https://example.test?token=x).")),
    /\?token=\[redacted\]\)\.$/m,
  );
});

test("redacts non-Bearer auth schemes and embedded X-Api-Key headers", () => {
  const md = exported(
    assistant(
      "curl -H 'Authorization: Basic dXNlcjpwYXNz' -H 'X-Api-Key: k3y-credential' http://x",
    ),
  );
  assert.doesNotMatch(md, /dXNlcjpwYXNz|k3y-credential/);
  assert.match(md, /Authorization: Basic \[redacted\]/);
  assert.match(md, /X-Api-Key: \[redacted\]/);
});

test("redacts OAuth client secrets, refresh/id tokens and bare API_KEY assignments", () => {
  const md = exported(
    user(
      '{"client_secret":"cs-credential","refresh_token":"rt-credential","id_token":"it-credential"}',
    ),
    user("https://auth.example/token?client_secret=qs-credential&refresh_token=qr-credential"),
    user("API_KEY=env-credential CLIENT_SECRET=env2-credential"),
  );
  assert.doesNotMatch(
    md,
    /cs-credential|rt-credential|it-credential|qs-credential|qr-credential|env-credential|env2-credential/,
  );
});

test("keeps the closing backtick after a redacted Bearer value", () => {
  assert.match(
    exported(assistant("const h = `Bearer opaque-credential`;")),
    /`Bearer \[redacted\]`;/,
  );
});

test("leaves quoted prose starting with an auth scheme word untouched", () => {
  const text = 'He said "Basic training" and "Token limits" apply.';
  assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
});

test("redacts Digest headers, quoted non-Bearer schemes and form-encoded secrets", () => {
  const md = exported(
    user('Authorization: Digest username="u", nonce="n0nce", response="d1gest-credential"'),
    assistant('headers.set("Authorization", "Token tok-credential")'),
    user("client_secret=form-credential&grant_type=client_credentials"),
  );
  assert.doesNotMatch(md, /n0nce|d1gest-credential|tok-credential|form-credential/);
  assert.match(md, /grant_type=client_credentials/);
});

test("keeps whole backtick-adjacent CLI secrets redacted", () => {
  const md = exported(user("run `HF_TOKEN=abc`def` and --password=ab`cd-credential"));
  assert.doesNotMatch(md, /abc|cd-credential/);
});

test("leaves auth header prose untouched", () => {
  const text = "The X-Api-Key: header and Authorization: Basic authentication are both supported.";
  assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
});

test("redacts prefixed provider tokens (GitHub, GitLab, AWS, Google, Slack, Stripe, npm, PyPI, JWT)", () => {
  const md = exported(
    user(`pat ${join("gh", "p_", "1234567890abcdefghijklmnopqrstuvwx")}`),
    user(`fine ${join("github", "_pat_", "11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz")}`),
    user(`gitlab ${join("gl", "pat-", "1234567890abcdefghij")}`),
    user(`aws ${join("AK", "IA", "IOSFODNN7EXAMPLE")}`),
    user(`google ${join("AI", "za", "SyD-1234567890abcdefghijklmnopqrst0")}`),
    user(`slack ${join("xox", "b-", "123456789012-abcdefghijklmnop")}`),
    user(`stripe ${join("sk", "_live_", "1234567890abcdefghijklmn")}`),
    user(`npm ${join("np", "m_", "1234567890abcdefghijABCDEFGHIJ000000")}`),
    user(`pypi ${join("pyp", "i-", "AgEIcHlwaS5vcmcCJGE1MjM0NTY3ODkwMTIzNDU2Nzg5")}`),
    user(
      `jwt ${join(
        "eyJ",
        "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        ".",
        "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
        ".",
        "abcdefghijklmnopqr",
      )}`,
    ),
  );
  assert.doesNotMatch(
    md,
    /ghp_1234567890|github_pat_11|glpat-|AKIAIOSFODNN7|AIzaSy|xoxb-|sk_live_|npm_1234|pypi-AgEI|eyJhbGci/i,
  );
  assert.match(md, /pat \[redacted\]/);
});

test("redacts Discord and Slack webhook URLs and multiline PEM private keys", () => {
  const md = exported(
    user(
      `notify ${join("https://discord.com/api/webh", "ooks/", "1465013860300755116/abcdefghijklmnopqrstuvwx1")}`,
    ),
    user(
      `slack ${join("https://hooks.slack.com/serv", "ices/", "T00000000/B00000000/abcdefghijklmnopqrstuv")}`,
    ),
    user(
      "pem -----BEGIN OPENSSH PRIVATE KEY-----\nAAAABBBBCCCC\nDDDDEEEE\n-----END OPENSSH PRIVATE KEY----- tail",
    ),
  );
  assert.doesNotMatch(md, /14650|T00000000|AAAABBBBCCCC|DDDDEEEE/);
  assert.match(md, /notify \[redacted\]/);
  assert.match(md, /pem \[redacted\] tail/);
});

test("leaves non-secret lookalikes untouched", () => {
  const text = "ports 8080, path /models/hf_cache, tokens/sec 42, and Basic training.";
  assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
});

test("redacts mixed-case schemes and quoted Digest arguments", () => {
  const md = exported(
    user("Authorization: bAsIc dXNlcjpwYXNz"),
    assistant(
      'headers.set("Authorization", "Digest username=\\"u\\", response=\\"d1gest-credential\\"")',
    ),
    assistant("headers.set('Authorization', 'Digest nonce=n0nce, response=r3sp')"),
    user("X-Api-Key: lowercase-only-credential"),
    user("curl -H 'authorization: token lowercasecredential'"),
  );
  assert.doesNotMatch(
    md,
    /dXNlcjpwYXNz|d1gest-credential|n0nce|r3sp|lowercase-only-credential|lowercasecredential/,
  );
});

test("redacts credentials embedded in database and service URLs", () => {
  const md = exported(
    user("postgres://admin:s3cr3tPassw0rd@db.internal:5432/app"),
    user("mongodb+srv://user:SuperSecret1@cluster.mongodb.net/db"),
    user("redis://:emptyUserPass@cache.internal:6379/0"),
  );
  assert.doesNotMatch(md, /s3cr3tPassw0rd|SuperSecret1|emptyUserPass/);
  assert.match(md, /postgres:\/\/admin:\[redacted\]@db\.internal/);
  assert.match(md, /mongodb\+srv:\/\/user:\[redacted\]@cluster/);
});

test("redacts DB URL passwords containing @ or /", () => {
  const atSign = exported(user("postgres://u:p@ss@host/db"));
  assert.doesNotMatch(atSign, /p@ss/);
  assert.match(atSign, /postgres:\/\/u:\[redacted\]@host\/db/);

  const slash = exported(user("https://user:pa/ss@host/x"));
  assert.doesNotMatch(slash, /pa\/ss/);
  assert.match(slash, /https:\/\/user:\[redacted\]@host\/x/);
});

test("redacts SendGrid API keys", () => {
  const md = exported(
    user("SG.aBcDeFgHiJkLmNoPqRsTuV.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhI"),
  );
  assert.doesNotMatch(md, /aBcDeFgHiJkLmNoPqRsTuV|AbCdEfGhIjKlMnOpQrStUvWxYz/);
  assert.match(md, /\[redacted\]/);
});

test("redacts secret access keys, session tokens and storage account keys", () => {
  const md = exported(
    user("AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
    user("AWS_SESSION_TOKEN=FAKEsessionToken0000"),
    user(
      "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=Zm9vYmFyYmF6MDAwMA==;EndpointSuffix=core.windows.net",
    ),
  );
  assert.doesNotMatch(md, /wJalrXUtnFEMI|FAKEsessionToken0000|Zm9vYmFyYmF6MDAwMA/);
  assert.match(md, /AWS_SECRET_ACCESS_KEY=\[redacted\]/);
  assert.match(md, /AccountKey:?=\[redacted\]|AccountKey=\[redacted\]/);
});

test("redacts Hugging Face organization tokens", () => {
  const md = exported(user("token hf_org_abcdefghijklmnopqrstuvwxyz here"));
  assert.doesNotMatch(md, /hf_org_abcdefghijklmnop/);
  assert.match(md, /token \[redacted\] here/);
});

test("redacts password, passphrase and PWD env assignments", () => {
  const md = exported(
    user("DB_PASSWORD=hunter2pass"),
    user("PASSWORD=letmein-now"),
    user("MYSQL_PWD=s3cretpw"),
    user("SERVICE_PASSPHRASE=correcthorsebattery"),
  );
  assert.doesNotMatch(md, /hunter2pass|letmein-now|s3cretpw|correcthorsebattery/);
  assert.match(md, /DB_PASSWORD=\[redacted\]/);
  assert.match(md, /MYSQL_PWD=\[redacted\]/);
});

test("redacts ADO.NET Password/Pwd keys and lowercase env keys", () => {
  const md = exported(
    user("Server=tcp:db;Password=Pa55w0rd;User ID=sa"),
    user("Data Source=x;Pwd=abc123;"),
    user("db_password=lowercase-secret"),
  );
  assert.doesNotMatch(md, /Pa55w0rd|abc123|lowercase-secret/);
  assert.match(md, /Password=\[redacted\]/i);
  assert.match(md, /Pwd=\[redacted\]/i);
  assert.match(md, /db_password=\[redacted\]/);
});

test("redacts Twilio, New Relic, Groq and xAI provider tokens", () => {
  const joined = (...parts: string[]) => parts.join("");
  const md = exported(
    user(`twilio ${joined("SK", "0123456789abcdef", "0123456789abcdef")}`),
    user(`acct ${joined("AC", "0987654321fedcba", "0987654321fedcba")}`),
    user(`newrelic ${joined("NRAK", "-", "ABCDEFGHIJKLMNOPQRST1234")}`),
    user(`groq ${joined("gsk", "_", "0123456789abcdefghijklmnopqrstuvwxyz")}`),
    user(`xai ${joined("xai", "-", "0123456789abcdefghijklmnopqrstuvwxyz")}`),
  );
  assert.doesNotMatch(md, /SK0123456789abcdef|AC0987654321fedcba|NRAK-|gsk_|xai-/);
  assert.match(md, /twilio \[redacted\]/);
});

test("redacts Azure Service Bus keys and SAS signatures", () => {
  const md = exported(
    user("Endpoints=sb://acme.servicebus.windows.net/;SharedAccessKey=abc123def456hI=;"),
    user("open https://acme.blob.core.windows.net/c?sv=2021&sig=abc%2Fdef%3D&x=1"),
  );
  assert.doesNotMatch(md, /abc123def456hI|abc%2Fdef%3D/);
  assert.match(md, /SharedAccessKey=\[redacted\]/);
  assert.match(md, /sig=\[redacted\]/);
});

test("redacts presigned URL signatures and session tokens", () => {
  const md = exported(
    user(
      "GET https://bucket.s3.amazonaws.com/key?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=abcdef1234567890&X-Amz-Security-Token=supersecret-token-value",
    ),
    user("signed https://storage.example/object?X-Goog-Signature=deadbeefdeadbeef"),
  );
  assert.doesNotMatch(md, /abcdef1234567890|supersecret-token-value|deadbeefdeadbeef/);
  assert.match(md, /X-Amz-Signature=\[redacted\]/);
  assert.match(md, /X-Amz-Security-Token=\[redacted\]/);
  assert.match(md, /X-Goog-Signature=\[redacted\]/);
});

test("redacts Stripe webhook signing secrets", () => {
  const secret = ["whsec", "0123456789abcdef0123456789abcdef"].join("_");
  assert.doesNotMatch(exported(user(`signing ${secret}`)), /0123456789abcdef/);
  assert.match(exported(user(`signing ${secret} here`)), /signing \[redacted\] here/);
});

test("leaves password and signal prose untouched", () => {
  const text = "Bypass mode, a signal to me, and reset the password on maxi-shape.";
  assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
});

test("redacts cookie and set-cookie header values", () => {
  const md = exported(
    user("Cookie: session=supersecretsession"),
    user("Set-Cookie: sid=also-secret; HttpOnly; Secure"),
  );
  assert.doesNotMatch(md, /supersecretsession|also-secret/);
  assert.match(md, /Cookie: \[redacted\]/);
  assert.match(md, /Set-Cookie: \[redacted\]/);
});

test("redacts non-standard authorization schemes with credential-looking values", () => {
  const md = exported(
    user("Authorization: SSWS opaque-credential"),
    user("Authorization: Hawk abc123"),
  );
  assert.doesNotMatch(md, /opaque-credential|abc123/);
  assert.match(md, /Authorization: SSWS \[redacted\]/);
  assert.match(md, /Authorization: Hawk \[redacted\]/);
});

test("keeps auth-scheme prose untouched after adding generic scheme support", () => {
  const text: string =
    "The X-Api-Key: header and Authorization: Basic authentication are both supported.";
  assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
});

test("redacts bare bearer credentials outside quoted contexts", () => {
  const md = exported(user("send Bearer opaque-credential here"));
  assert.doesNotMatch(md, /opaque-credential/);
  assert.match(md, /send Bearer \[redacted\] here/);
});

test("redacts PGP private key blocks", () => {
  const md = exported(
    user(
      "pem -----BEGIN PGP PRIVATE KEY BLOCK-----\nABC123DEF\nGHI789\n-----END PGP PRIVATE KEY BLOCK----- tail",
    ),
  );
  assert.doesNotMatch(md, /ABC123DEF|GHI789/);
  assert.match(md, /pem \[redacted\] tail/);
});

test("redacts OAuth session identifier query params", () => {
  const md = exported(
    user("https://auth.example/callback?sessionid=abc123&state=xyz&jsessionid=def456"),
  );
  assert.doesNotMatch(md, /sessionid=abc123|jsessionid=def456/);
  assert.match(md, /sessionid=\[redacted\]/);
});

test("redacts credential-bearing custom headers", () => {
  const md = exported(
    user("X-Auth-Token: opaque-credential"),
    user("X-MCP-Token: opaque-credential"),
    user("Private-Token: opaque-credential"),
    user("X-Hub-Signature-256: sha256=opaque-credential"),
  );
  assert.doesNotMatch(md, /opaque-credential|sha256=opaque/);
  assert.match(md, /X-Auth-Token: \[redacted\]/);
  assert.match(md, /Private-Token: \[redacted\]/);
  assert.match(md, /X-Hub-Signature-256: \[redacted\]/);
});

test("redacts api-key and Azure APIM subscription key headers", () => {
  const md = exported(
    user("api-key: opaque-credential"),
    user("curl -H 'api-key: opaque-credential' https://x"),
    user("Ocp-Apim-Subscription-Key: opaque-credential"),
    user("api-key=opaque-credential"),
  );
  assert.doesNotMatch(md, /opaque-credential/);
  assert.match(md, /api-key: \[redacted\]/i);
  assert.match(md, /Ocp-Apim-Subscription-Key: \[redacted\]/i);
});

test("keeps api-key prose untouched", () => {
  for (const text of [
    "Use the api-key: header with your gateway key.",
    "Set api-key in the client config.",
  ]) {
    assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
  }
});

test("keeps non-credential custom headers and API version headers untouched", () => {
  const text = "X-Api-Version: 2024-01-01";
  assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
});

test("redacts known authorization schemes with opaque lowercase credentials", () => {
  const md = exported(
    user("Authorization: ApiKey opaquecredential"),
    user("Authorization: AWS4-HMAC-SHA256 opaquecredential"),
  );
  assert.doesNotMatch(md, /opaquecredential/);
  assert.match(md, /Authorization: ApiKey \[redacted\]/);
  assert.match(md, /Authorization: AWS4-HMAC-SHA256 \[redacted\]/);
});

test("redacts Shopify, Sentry, RubyGems, DigitalOcean and GitLab runner tokens", () => {
  const md = exported(
    user(`shop ${join("shp", "at_", "0123456789abcdef0123456789abcdef")}`),
    user(`sentry ${join("sntryu_", "0123456789abcdef0123456789abcdef")}`),
    user(`gems ${join("rubygems_", "0123456789abcdef0123456789abcdef")}`),
    user(`ocean ${join("dop_v1_", "0123456789abcdef".repeat(4))}`),
    user(`runner ${join("gl", "rt-", "0123456789abcdefghij")}`),
  );
  assert.doesNotMatch(md, /shpat_|sntryu_|rubygems_|dop_v1_|glrt-/);
});

test("redacts Vault, Databricks, Doppler, Linear and Telegram bot tokens", () => {
  const md = exported(
    user(`vault ${join("hvs.", "CAESIJ0123456789abcdefABCDEF")}`),
    user(`batch ${join("hvb.", "0123456789abcdefghijABCDEF")}`),
    user(`dbx ${join("dapi", "0123456789abcdef0123456789abcdef")}`),
    user(`doppler ${join("dp.pt.", "0123456789abcdefghijklmnopqrstuvwxyzABCD")}`),
    user(`linear ${join("lin_api_", "0123456789abcdefghijklmnopqrstuvwxyz")}`),
    user(`telegram 123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw1`),
  );
  assert.doesNotMatch(
    md,
    /hvs\.CAES|hvb\.0123|dapi012345|dp\.pt\.0123|lin_api_0123|123456789:AAHdq/,
  );
});

test("keeps bearer, header-like and authentication prose untouched", () => {
  for (const text of [
    "Send the Bearer token.",
    "Use Bearer token-based auth for v2.",
    "X-Author: Bryan",
    "X-Keyboard-Layout: us",
    "Authentication: uses the OAuth2 flow",
    "Authorization: see docs/auth.md.",
  ]) {
    assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
  }
});

test("keeps bold markup intact when redacting bold credential headers", () => {
  const md = exported(user("**X-Auth-Token:** opaque-credential"));
  assert.doesNotMatch(md, /opaque-credential/);
  assert.match(md, /\*\*X-Auth-Token:\*\* \[redacted\]/);
});

test("redacts Perplexity, Supabase, Pinecone, Together, Notion and Apify tokens", () => {
  const md = exported(
    user(`perplexity ${join("pp", "lx-", "0123456789abcdef0123456789abcdef")}`),
    user(`supabase ${join("s", "bp_", "0123456789abcdef0123456789abcdef")}`),
    user(`supabase-secret ${join("sb_secret_", "0123456789abcdefghijklmnop")}`),
    user(`supabase-oauth ${join("sbp_oauth_", "0123456789abcdefghij")}`),
    user(
      `pinecone ${join("pc", "sk_", "4x7aBc_", "8dEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGhIjKlMnOpQrStUvWxYz")}`,
    ),
    user(`together ${join("tgp", "_v1_", "0123456789abcdef0123456789abcdef")}`),
    user(`notion ${join("secret_", "0123456789abcdef0123456789abcdef0123456789abcdef")}`),
    user(`notion-new ${join("ntn_", "0123456789abcdef0123456789abcdef0123456789")}`),
    user(`apify ${join("apify", "_api_", "0123456789abcdefghijklmnopqrstuvwxyz")}`),
  );
  assert.doesNotMatch(
    md,
    /pplx-0123|sbp_0123|sb_secret_|sbp_oauth_|pcsk_4x7|tgp_v1_0123|secret_0123|ntn_0123|apify_api_0123/,
  );
});

test("redacts Google OAuth, Cloudflare and Discord bot tokens", () => {
  const md = exported(
    user(`google ${join("ya", "29.", "a0AfH6Sabcdefghijklmnopqrstuvwxyz012345")}`),
    user(
      `cf ${join("v1.0-", "0123456789abcdef01234567", "-", "0123456789abcdef".repeat(9), "01")}`,
    ),
    user(`cf2 ${join("cf", "ut_", "0123456789abcdefghijklmnopqrstuvwxyzABCD")}`),
    user(`cf3 ${join("cf", "at_", "0123456789abcdefghijklmnopqrstuvwxyzABCD")}`),
    user(
      `discord ${join("MTQ2NTAxMzg2MDMwMDc1NTExNg", ".GxYzAb.", "abcdefghijklmnopqrstuvwxyz1234")}`,
    ),
  );
  assert.doesNotMatch(md, /ya29\.|v1\.0-0123|cfut_|cfat_|MTQ2NTAx/);
});

test("keeps short Google OAuth doc placeholders untouched", () => {
  for (const text of [
    "Google tokens start with ya29.a0 or ya29.xxx in docs.",
    "e.g. ya29.example-token",
  ]) {
    assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
  }
});

test("keeps the sentence period after a redacted Google OAuth token", () => {
  assert.match(
    exported(user("see ya29.a0AfH6Sabcdefghijklmnopqrstuvwxyz012345.")),
    /^## You\n\nsee \[redacted\]\.$/m,
  );
});

test("leaves bare 40-character tokens alone without AWS context", () => {
  const bare = join("wJalrXUtnFEMI", "/K7MDENG/", "bPxRfiCYEXAMPLEKEY");
  const text = `creds ${bare} here`;
  assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
});

test("keeps AWS secret assignments redacted", () => {
  const bare = join("wJalrXUtnFEMI", "/K7MDENG/", "bPxRfiCYEXAMPLEKEY");
  assert.doesNotMatch(exported(user(`AWS_SECRET_ACCESS_KEY=${bare}`)), /wJalrXUtnFEMI/);
});

test("redacts curl -u/--user credentials", () => {
  const md = exported(
    user("curl -u user:pass https://x"),
    user("curl --user user:pass https://x"),
    user("curl --user=user:pass https://x"),
  );
  assert.doesNotMatch(md, /user:pass/);
  assert.match(md, /curl -u \[redacted\] https:\/\/x/);
  assert.match(md, /curl --user \[redacted\] https:\/\/x/);
});

test("redacts *_KEY_BASE and *_SECRET_BASE env assignments", () => {
  const md = exported(user("SECRET_KEY_BASE=abcdef123456"), user("RAILS_SECRET_BASE=zyxwvu987654"));
  assert.doesNotMatch(md, /abcdef123456|zyxwvu987654/);
  assert.match(md, /SECRET_KEY_BASE=\[redacted\]/);
});

test("redacts unquoted YAML/prose secret assignments", () => {
  const md = exported(
    user("password: hunter2"),
    user("secret_key: abcdef123"),
    user("db_password: letmein"),
  );
  assert.doesNotMatch(md, /hunter2|abcdef123|letmein/);
  assert.match(md, /password: \[redacted\]/);
  assert.match(md, /secret_key: \[redacted\]/);
});

test("leaves unquoted prose assignments untouched", () => {
  for (const text of ["token: see docs", "Authorization: see docs/auth.md."]) {
    assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
  }
});

test("redacts quoted api-key forms, case variants and mid-line header values", () => {
  const md = exported(
    user('api-key="opaque-credential"'),
    user("api-key='abc def'"),
    user("api-key = 'abc def'"),
    user("API-KEY=x"),
    user("Api-Key=x"),
    user("API-KEY: x"),
    user("x api-key: Abc123Secret"),
  );
  assert.doesNotMatch(md, /opaque-credential|abc def|Abc123Secret/);
  assert.match(md, /api-key=\[redacted\]/);
  assert.match(md, /API-KEY=\[redacted\]/);
  assert.match(md, /API-KEY: \[redacted\]/);
});

test("redacts APIM subscription keys in JSON, call, query and header forms", () => {
  const md = exported(
    user('{"Ocp-Apim-Subscription-Key": "opaque-credential"}'),
    user("headers.set('Ocp-Apim-Subscription-Key', 'opaque-credential')"),
    user("https://x?subscription-key=opaque-credential&x=1"),
    user("Ocp-Apim-Subscription-Key: opaque-credential"),
  );
  assert.doesNotMatch(md, /opaque-credential/);
  assert.match(md, /"Ocp-Apim-Subscription-Key": "\[redacted\]"/);
  assert.match(md, /'Ocp-Apim-Subscription-Key', '\[redacted\]'/);
  assert.match(md, /subscription-key=\[redacted\]/);
});

test("redacts quoted, joined, bundled and proxy curl credentials", () => {
  const md = exported(
    user("curl -u 'user:p@ss' https://x"),
    user("curl --user 'admin:S3cr3t!' https://x"),
    user('curl -u "user:pass" https://x'),
    user("curl -uuser:pass https://x"),
    user("curl -su user:pass https://x"),
    user("curl -u KEY: https://x"),
    user("curl -u :token https://x"),
    user("curl -U user:pass https://x"),
    user("curl --proxy-user user:pass https://x"),
  );
  assert.doesNotMatch(md, /user:p@ss|admin:S3cr3t|user:pass|:token|KEY:/);
  assert.match(md, /curl -u \[redacted\] https:\/\/x/);
  assert.match(md, /curl -su \[redacted\] https:\/\/x/);
  assert.match(md, /curl --proxy-user \[redacted\] https:\/\/x/);
});

test("leaves non-curl -u commands untouched", () => {
  for (const text of [
    "docker run -u 1000:1000 image",
    "sort -u file:line",
    "python -u script.py:main",
    "ps -u root:wheel",
    "git log -u origin:main",
  ]) {
    assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
  }
});

test("redacts secret_key_base YAML lines and keeps whole value tails hidden", () => {
  const md = exported(
    user("secret_key_base: abcdef123456"),
    user("SECRET_KEY_BASE: abcdef123456"),
    user("password: hunter 2 words"),
    user('password: hun"ter2'),
  );
  assert.doesNotMatch(md, /abcdef123456|hunter|2 words|ter2/);
  assert.match(md, /secret_key_base: \[redacted\]/);
  assert.match(md, /SECRET_KEY_BASE: \[redacted\]/);
  assert.match(md, /password: \[redacted\]/);
});

test("keeps non-secret key config fields, prose validation lines and header docs untouched", () => {
  for (const text of [
    "sort_key: created_at",
    "foreign_key: user_id",
    "cache_key: user-1",
    "partition_key: tenant_id",
    "idempotency_key: order_42",
    "max_token: 4096",
    "Password: Must be at least 8 characters",
    "api-key: header used by the client",
    "The Ocp-Apim-Subscription-Key: header identifies the gateway.",
  ]) {
    assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
  }
});

test("keeps paths, HF model IDs, CamelCase identifiers and dotted chains intact", () => {
  for (const text of [
    "path /Users/bryan/Projects/LocalStudio/v2/App ok",
    "open /srv/data/paperclip/studio/home/Agent1/x now",
    "model NousResearch/Hermes3Llama31B8InstructFP8 loaded",
    "fn handleOAuth2CallbackResponseValidationV1()",
    "sessionToMarkdownExporter.format.normalizeTrajectoryMessages",
    "pkg.sessionToMarkdownExporter.format.normalizeTrajectoryMessages.call",
    "local_owner_controller_v1.status.active_inference_connections_total",
    "local-studio-production-db.docker.internal-cluster-east-1-node01",
    "commit d670460b4b4aece5915caf5c68d12f560a9fe3e4 landed",
    "pkg.ModelContextProtocolServer.format.normalizeTrajectoryMessages",
    "ModelContextProtocolServer.format.normalizeTrajectoryMessages",
    "MainProductionDatabaseHost.docker.internal-cluster-east-1-node01",
    "a.MTQ2NTAxMzg2MDMwMDc1NTExNg.GxYzAb.abcdefghijklmnopqrstuvwxyz1234",
  ]) {
    assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
  }
});

test("redacts header pair-call values with mixed quotes and leaves code pairs untouched", () => {
  const md = exported(
    assistant(`headers.set('x-api-key', "ab'cd")`),
    assistant(`const SENSITIVE = ["password", "token", "secret"];`),
    assistant("form.get('password', '')"),
    assistant(`t("password", "Password")`),
  );
  assert.doesNotMatch(md, /ab'cd/);
  assert.match(md, /headers\.set\('x-api-key', "\[redacted\]"\)/);
  assert.match(md, /const SENSITIVE = \["password", "token", "secret"\];/);
  assert.match(md, /form\.get\('password', ''\)/);
  assert.match(md, /t\("password", "Password"\)/);
});

test("redacts curl mixed-quote, continued and JSON argv credentials", () => {
  const md = exported(
    user('curl -u user:"pa ss" https://x'),
    user("curl https://x \\\n  -u user:pass"),
    user(`curl https://x \\\n  --user 'admin:SECRET'`),
    user(`["curl", "-u", "user:pass"]`),
  );
  assert.doesNotMatch(md, /pa ss|user:pass|admin:SECRET/);
  assert.match(md, /curl -u \[redacted\] https:\/\/x/);
  assert.match(md, /\["curl", "-u", "\[redacted\]"\]/);
});

test("keeps code-like YAML and prose lines untouched while redacting secret assignments", () => {
  for (const text of [
    "  password: string;",
    "    password: str",
    "  password: z.string().min(8),",
    "secret: true",
    "secret: false",
    "password: null",
    "password: |",
    "password: ${{ secrets.DB_PASSWORD }}",
    "password: must be at least 8 characters",
    "Password: Enter it, then press OK.",
    "num_secret: 3",
    "api-key = loadKey()",
  ]) {
    assert.doesNotMatch(exported(user(text)), /\[redacted\]/);
  }
  const md = exported(
    user("- password: hunter"),
    user("user: bob, password: hunter"),
    user("api_key: abcdefgh"),
    user("  api_key: abcdefgh"),
    user("auth_token: abcdefgh1"),
    user("client_token: abcdefgh"),
    user("subscription_key: abc123"),
    user("curl -H api-key:abcdefgh"),
    user("Ocp-Apim-Subscription-Key: abcdef more"),
    user("password: Correct horse battery staple"),
    user("GITHUB_TOKEN: abcdefgh"),
    user("NPM_TOKEN: abcdefgh"),
    user("STRIPE_KEY: abcdefgh"),
    user("SIGNING_KEY: abcdefgh"),
    user("token: abc-123"),
    user("access_token: abcdefgh"),
  );
  assert.doesNotMatch(md, /hunter|abcdefgh|abc123|Correct horse|abcdef more/);
  assert.match(md, /- password: \[redacted\]/);
  assert.match(md, /user: bob, password: \[redacted\]/);
  assert.match(md, /api_key: \[redacted\]/);
  assert.match(md, /GITHUB_TOKEN: \[redacted\]/);
  assert.match(md, /token: \[redacted\]/);
});

test("keeps non-curl -u commands and wget user agents untouched", () => {
  for (const text of [
    "wget -U agent:1.0 https://x",
    "I ran curl earlier; then sort -u file:line",
    "docker run -u 1000:1000 curlimages/curl",
    "echo curl; docker run -u 1000:1000 img",
  ]) {
    assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
  }
});

test("does not double-redact already redacted assignments and query values", () => {
  for (const text of [
    "password=[redacted]",
    "api-key=[redacted]",
    "https://x?api_key=[redacted]&x=1",
  ]) {
    assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
  }
});
test("redacts unquoted secret values with punctuation, comments and odd prefixes", () => {
  for (const text of [
    "password: hunter2.",
    "client_secret: abc123.defGHI",
    "password: hunter2 # must rotate",
    "password: reset-hunter2",
    "db_password: see-hunter2",
    "password: hunter2,",
    "password: P(ssw0rd",
  ]) {
    assert.doesNotMatch(exported(user(text)), /hunter2|abc123|defGHI|ssw0rd/);
  }
});

test("redacts secret setter calls beyond headers and keeps prose and config untouched", () => {
  const md = exported(
    user(`form.append("password", "s3cret")`),
    user(`params.set("api_key", "s3cret")`),
    user(`localStorage.setItem("token", "s3cret")`),
  );
  assert.doesNotMatch(md, /s3cret/);
  for (const text of [
    "SORT_KEY: created_at",
    "PRIMARY_KEY: id",
    "MAX_TOKEN: 4096",
    "token: 1024",
    "const body = { password: userInput }",
    "token: await getToken()",
    "The token: field is documented",
  ]) {
    assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
  }
});

test("redacts quoted, attached, path and non-flag curl continuation credentials", () => {
  const md = exported(
    user("curl -u 'admin:pa;ss' https://x"),
    user("curl -u admin:pa|ss"),
    user("/usr/bin/curl -u admin:pw"),
    user("curl.exe -u admin:pw"),
    user("curl -sS \\\n  https://x -u admin:pw"),
  );
  assert.doesNotMatch(md, /pa;ss|pa\|ss|admin:pw/);
  assert.match(md, /\/usr\/bin\/curl -u \[redacted\]/);
  assert.match(md, /curl\.exe -u \[redacted\]/);
});

test("redacts header pair calls and secret values that skip rules previously exempted", () => {
  const md = exported(
    user(`xhr.setRequestHeader("X-API-Key", "lowercaseonly")`),
    user(`res.setHeader("Authorization", "lowercaseonly")`),
    user(`req.header("x-api-key", "lowercaseonly")`),
    user(`["x-api-key", "lowercaseonly"]`),
    user(`new Headers([["authorization", "lowercaseonly"]])`),
    user("api_key: 12345678901234567890"),
    user("access_token: 9876543210"),
    user("SECRET_KEY: 123456"),
    user("api_key: my_secret_password"),
    user("secret_key: correct_horse_battery"),
    user("token: correct_horse"),
    user("API_KEY: abc"),
    user("AUTH_TOKEN: xyz"),
    user("use password: hunterTwo to log in"),
  );
  assert.doesNotMatch(
    md,
    /lowercaseonly|12345678901234567890|9876543210|my_secret_password|correct_horse|hunterTwo/,
  );
});

test("redacts secrets followed by prose comments or prose tails", () => {
  const md = exported(
    user("db_password: hunter2 # value is documented in wiki"),
    user("login with password: hunter2 which identifies you"),
    user("password: hunter2 # this is required"),
    user("password: hunter2 # is optional"),
    user("password: must-have-1234"),
    user("password: required!X9"),
    user("password: click-clack99"),
    user("password: header-9xQ"),
    user("password: hunter(2)"),
    user("password: Summer(2024)"),
  );
  assert.doesNotMatch(
    md,
    /hunter2|must-have-1234|required!X9|click-clack99|header-9xQ|hunter\(2\)|Summer\(2024\)/,
  );
});

test("keeps UI labels, property access and curl continuation commands untouched", () => {
  for (const text of [
    `i18n.add("password", "Password")`,
    `translations.set("token", "Token")`,
    `labels.put("secret", "Secret")`,
    "password: form.password,",
    "token: obj.value",
  ]) {
    assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
  }
  const md = exported(user("C:\\Windows\\System32\\curl.exe -u admin:hunter2"));
  assert.doesNotMatch(md, /admin:hunter2/);
  const cont = exported(user("curl https://x \\\n  echo -u a:b"));
  assert.match(cont, /echo -u a:b/);
});

test("redacts APIM and apiKey assignments across env, bracket and wget forms", () => {
  const md = exported(
    user("Ocp-Apim-Subscription-Key=abcd1234"),
    user('apiKey = "abcd1234"'),
    user("headers['Ocp-Apim-Subscription-Key'] = 'abcd1234'"),
    user("$env:AZURE_API_KEY = 'abcd1234'"),
    user("wget --http-password=secretpw https://x"),
    user("wget --proxy-password=secretpw https://x"),
  );
  assert.doesNotMatch(md, /abcd1234|secretpw/);
  assert.match(md, /Ocp-Apim-Subscription-Key=\[redacted\]/);
  assert.match(md, /headers\['Ocp-Apim-Subscription-Key'\] = '\[redacted\]'/);
});

test("keeps shell separators and scopes curl credentials to curl commands", () => {
  const md = exported(
    user("curl -u user:pw; echo ok"),
    user('curl -u "user:pw" && echo ok'),
    user("curl -u user:pw | tee log"),
    user("curl x \\\n -o out ; docker run -u 1000:1000 i"),
    user("docker run -u 1000:1000 /usr/bin/curl -u admin:pw"),
  );
  assert.doesNotMatch(md, /user:pw|admin:pw/);
  assert.match(md, /curl -u \[redacted\]; echo ok/);
  assert.match(md, /curl -u \[redacted\] && echo ok/);
  assert.match(md, /curl -u \[redacted\] \| tee log/);
  assert.match(md, /docker run -u 1000:1000 i/);
  assert.match(md, /docker run -u 1000:1000 \/usr\/bin\/curl -u \[redacted\]/);
});

test("redacts JSON argv credentials without touching docker or wget user agents", () => {
  const md = exported(
    user(`["curl", "-u", "user:pass"]`),
    user(`['curl', '-u', "user'x:pass"]`),
    user(`["wget", "-U", "Agent:1"]`),
    user(`["ps", "-u", "root:root"]`),
    user(`["docker", "run", "-u", "1000:1000", "img"]`),
    user(`{"command": "curl -u \\"admin:SECRET\\" https://x"}`),
  );
  assert.doesNotMatch(md, /user:pass|user'x:pass|admin:SECRET/);
  assert.match(md, /\["curl", "-u", "\[redacted\]"\]/);
  assert.match(md, /\['curl', '-u', "\[redacted\]"\]/);
  assert.match(md, /\["wget", "-U", "Agent:1"\]/);
  assert.match(md, /\["ps", "-u", "root:root"\]/);
  assert.match(md, /\["docker", "run", "-u", "1000:1000", "img"\]/);
});

test("keeps prose validation lines and code references untouched", () => {
  for (const text of [
    "Password: 8 characters minimum",
    "Note: password: see docs",
    "token: form.password",
    "password: form.password,",
  ]) {
    assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
  }
});

test("stays linear on adversarial repeated input", () => {
  const inputs = [
    '"(."'.repeat(10000),
    '";/"'.repeat(10000),
    "a.".repeat(20000) + "set(",
    "curl " + ",-u".repeat(10000),
  ];
  const started = Date.now();
  for (const input of inputs) exported(user(input));
  assert.ok(Date.now() - started < 1000);
});

test("closes round 4 redaction gaps for continuations, prose comments and proxy auth", () => {
  const md = exported(
    user(`curl \\\n  "https://example.com" -u admin:SECRETPW`),
    user("curl \\\n  $URL -u admin:SECRETPW"),
    user("password: hunterTwoSecret # this field is required"),
    user("the api_key: hunterTwoSecret is required"),
    user("api_key: hunterTwoSecret # see docs"),
    user('headers.set("Proxy-Authorization", "Basic dXNlcjpodW50ZXJUd28=")'),
  );
  assert.doesNotMatch(md, /SECRETPW|hunterTwoSecret|dXNlcjpodW50ZXJUd28=/);
  assert.match(md, /"https:\/\/example\.com" -u \[redacted\]/);
  assert.match(md, /\$URL -u \[redacted\]/);
  assert.match(md, /password: \[redacted\]/);
  assert.match(md, /api_key: \[redacted\]/);
  assert.match(md, /"Proxy-Authorization", "\[redacted\]"/);
});

test("closes round 5 setter-chain, continuation and prose-tail gaps", () => {
  const md = exported(
    user(`req.headers().set('X-Api-Key', 'hunterTwoSecret')`),
    user(`req?.headers.set('X-Api-Key', 'hunterTwoSecret')`),
    user(`new Headers().set('x-api-key', 'hunterTwoSecret')`),
    user(`x=headers.set('X-Api-Key', 'hunterTwoSecret')`),
    user(`  .set('x-api-key', 'hunterTwoSecret')`),
    user(`  .setHeader('password', 'hunterTwoSecret')`),
    user(`.header("Proxy-Authorization", "hunterTwoSecret")`),
    user("Proxy-Authorization: hunterTwoSecret"),
    user(`curl -X POST \\\n  "$URL" -u admin:SECRETPW`),
    user("curl -X POST \\\n  $BASE/v1/items -u admin:SECRETPW"),
    user("curl -X POST \\\n  localhost:8080/v1 -u admin:SECRETPW"),
    user("curl \\\n  $(cat url.txt) -u admin:SECRETPW"),
    user("the api_key: huntertwosecret is required"),
    user("the password: correcthorse is required"),
    user("api_key: hunterTwoSecret see docs"),
    user("password: hunterTwoSecret (see docs)"),
    user("identifies password: hunterTwoSecret"),
  );
  assert.doesNotMatch(md, /hunterTwoSecret|SECRETPW|huntertwosecret|correcthorse/);
  assert.match(md, /headers\.set\('X-Api-Key', '\[redacted\]'\)/);
  assert.match(md, /\.set\('x-api-key', '\[redacted\]'\)/);
  assert.match(md, /"Proxy-Authorization", "\[redacted\]"/);
  assert.match(md, /Proxy-Authorization: \[redacted\]/);
  assert.match(md, /"https:\/\/example|\$URL|\$BASE|localhost|cat url|\$\(cat url\.txt\)/);
});

test("closes round 6 proxy scheme, prose tail and continuation gaps", () => {
  const md = exported(
    user("Proxy-Authorization: NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAA"),
    user("Proxy-Authorization: Negotiate YIIZhunterTwoSecretAbCdEfGh1234"),
    user("Proxy-Authorization: ApiKey hunterTwoSecretValue1234"),
    user("-H 'Proxy-Authorization: NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAA'"),
    user("password: hunterTwoSecret is documented"),
    user("password: Tr0ub4dor3 is listed in 1Password"),
    user("the password: click123 and token: hunterTwoSecret are listed"),
    user("the password: hunter2secret is shown below"),
    user("passwords are documented; password: huntertwosecret"),
    user("The token: field is documented"),
    user("h.set?.('x-api-key','hunterTwoSecret')"),
    user("h.set<string>('x-api-key','hunterTwoSecret')"),
    user("Authorization: hunterTwoSecret"),
    user("wget https://x \\\n--user=bob --http-password=SECRETPW"),
    user("wget https://x \\\n--ftp-password SECRETPW"),
    user("curl -s \\\nlocalhost -u admin:SECRETPW"),
    user("curl -sS \\\n-X POST \\\nhost -u admin:SECRETPW"),
    user("curl https://x -u \\\nadmin:SECRETPW"),
  );
  assert.doesNotMatch(
    md,
    /TlRMTVNTUAAB|YIIZhunterTwoSecret|hunterTwoSecretValue|hunterTwoSecret|Tr0ub4dor3|click123|hunter2secret|huntertwosecret|SECRETPW/,
  );
  assert.match(md, /Proxy-Authorization: NTLM \[redacted\]/);
  assert.match(md, /Proxy-Authorization: Negotiate \[redacted\]/);
  assert.match(md, /Proxy-Authorization: ApiKey \[redacted\]/);
  assert.match(md, /-H 'Proxy-Authorization: NTLM \[redacted\]'/);
  assert.match(md, /password: \[redacted\]\n/);
  assert.match(md, /The token: field is documented/);
  assert.match(md, /h\.set\?\.\('x-api-key','\[redacted\]'\)/);
  assert.match(md, /h\.set<string>\('x-api-key','\[redacted\]'\)/);
  assert.match(md, /Authorization: \[redacted\]/);
  assert.match(md, /--http-password=\[redacted\]/);
  assert.match(md, /--ftp-password \[redacted\]/);
  assert.match(md, /localhost -u \[redacted\]/);
  assert.match(md, /host -u \[redacted\]/);
  assert.match(md, /-u \\\n\[redacted\]/);
});

test("keeps code, type and prose bare Authorization values untouched", () => {
  for (const text of [
    "fetch(url, {headers: {Authorization: mySecretVar}})",
    "const headers = {Authorization: authHeader};",
    "Authorization: Bearer",
    "Authorization: Basic",
    "Authorization: None",
    "Authorization: required",
    "## Authorization: overview",
    "401 Unauthorized. Authorization: missing",
    "Authorization: [redacted]",
    "Authorization: ${TOKEN}",
    '-H "Authorization: ${TOKEN}"',
    "-H 'Authorization: {{api_key}}'",
    "Authorization: [hidden]",
  ]) {
    assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
  }
  const redacted = exported(user("Authorization: hunterTwoSecret"));
  assert.match(redacted, /Authorization: \[redacted\]/);
  assert.doesNotMatch(exported(user(redacted)), /\[redacted\]\]/);
  for (const text of [
    "Don't run `curl -H 'Authorization: hunterTwoSecret' -d '{\"a\":1}' https://x` in prod",
    "# don't forget: curl -H 'Authorization: hunterTwoSecret' -d '{\"a\":1}' https://x",
    "users' export: 'Authorization: hunterTwoSecret'",
    "2026-12-22 INFO request {method: GET} Authorization: hunterTwoSecret",
    "INFO export job headers Authorization: hunterTwoSecret",
  ]) {
    const out = exported(user(text));
    assert.doesNotMatch(out, /hunterTwoSecret/);
    assert.match(out, /Authorization: \[redacted\]/);
  }
  const longToken = "a".repeat(602);
  for (const [text, secret] of [
    ["Authorization: admin:hunter2pass", "hunter2pass"],
    ["Authorization: keyid123:hunterTwoSecret", "hunterTwoSecret"],
    ["curl -H 'Authorization: keyid123:hunterTwoSecret' https://x", "hunterTwoSecret"],
    [`curl -H "Authorization: user:hunterTwoSecret" https://x`, "hunterTwoSecret"],
    [`  -H "Authorization: tenant:hunterTwoSecret" \\`, "hunterTwoSecret"],
    ["Authorization: urn:secret:hunterTwoSecret", "hunterTwoSecret"],
    [`Authorization: ${longToken}`, longToken],
    [`curl -H 'Authorization: ${longToken}' https://x`, longToken],
    ["INFO request {id: 5}, Authorization: xKm9PqLrTvWz82Ab", "xKm9PqLrTvWz82Ab"],
  ] as const) {
    const out = exported(user(text));
    assert.doesNotMatch(out, new RegExp(secret));
    assert.match(out, /Authorization: \[redacted\]/);
  }
  for (const [text, expected] of [
    [
      `curl -H 'Authorization: hunterTwoSecret' -d '{"a":1}' https://x`,
      `curl -H 'Authorization: [redacted]' -d '{"a":1}' https://x`,
    ],
    [
      `curl -H 'Authorization: hunterTwoSecret' https://x | jq '{id}'`,
      `curl -H 'Authorization: [redacted]' https://x | jq '{id}'`,
    ],
    [
      `wget --header='Authorization: hunterTwoSecret' https://x/import.csv`,
      `wget --header='Authorization: [redacted]' https://x/import.csv`,
    ],
    [
      `{"level":"info","msg":"Authorization: hunterTwoSecret"}`,
      `{"level":"info","msg":"Authorization: [redacted]"}`,
    ],
    [`const h = 'Authorization: hunterTwoSecret';`, `const h = 'Authorization: [redacted]';`],
    [`export HDR='Authorization: hunterTwoSecret'`, `export HDR='Authorization: [redacted]'`],
  ] as const) {
    assert.match(exported(user(text)), new RegExp(expected.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  }
});

test("redacts YAML block secrets, extended query params and quoted secret fields", () => {
  const md = exported(
    user(
      "private_key: |\n  MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n  abcdefghijklmnop\nnext: ok",
    ),
    user("token: >\n  supersecrettokenvalue123"),
    user("https://x.test/cb?oauth_token=abc123secretvalue&api_token=def456secretvalue"),
    user("https://x.test/a?access_key=ghi789secretvalue"),
    user('{"private_key": "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"}'),
    user('{"passphrase": "hunter2secret", "credentials": "abcdef123456"}'),
    user(
      '{"api_token": "abcdef123456", "aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}',
    ),
  );
  assert.doesNotMatch(
    md,
    /MIIEvQ|abcdefghijklmnop|supersecrettokenvalue123|abc123secretvalue|def456secretvalue|ghi789secretvalue|hunter2secret|abcdef123456|wJalrXUtnFEMI/,
  );
  assert.match(md, /private_key: \|\n  \[redacted\]\n  \[redacted\]\nnext: ok/);
  assert.match(md, /token: >\n  \[redacted\]/);
  assert.match(md, /oauth_token=\[redacted\]&api_token=\[redacted\]/);
});

test("redacts Docker, Netlify, Google OAuth and Square provider tokens", () => {
  const md = exported(
    user(`docker ${join("dckr", "_pat_", "abcdefghijklmnopqrstuvwxyz123456")}`),
    user(`netlify ${join("nf", "p_", "abcdefghijklmnopqrstuvwxyz1234567890")}`),
    user(`google ${join("GOCS", "PX-", "abcdefghijklmnopqrstuvwxyz1234")}`),
    user(`square ${join("sq0", "atp-", "abcdefghijklmnopqrstuv")}`),
  );
  assert.doesNotMatch(md, /dckr_pat_|nfp_|GOCSPX-|sq0atp-/);
});

test("redacts CLI password flags, standalone password env vars and inline token headers", () => {
  const md = exported(
    user("PGPASSWORD=hunter2 psql -h db.internal"),
    user("SSHPASS=secretpass sshpass -e ssh host"),
    user("REDISCLI_AUTH=redispass redis-cli ping"),
    user("sshpass -p hunter2 ssh user@host"),
    user("redis-cli -a hunter2 ping"),
    user("docker login -u me -p hunter2 registry.test"),
    user("mysql -u root -phunter2 appdb"),
    user("curl -H 'x-auth-token: abc123secret' https://x.test"),
  );
  assert.doesNotMatch(md, /hunter2|secretpass|redispass|abc123secret/);
  assert.match(md, /PGPASSWORD=\[redacted\]/);
  assert.match(md, /sshpass -p \[redacted\] ssh user@host/);
  assert.match(md, /mysql -u root -p\[redacted\] appdb/);
  assert.match(md, /x-auth-token: \[redacted\]/);
});

test("keeps short-prefix provider token lookalikes and non-secret custom headers untouched", () => {
  for (const text of [
    "ops_configuration_management_service_worker",
    "re_sendgrid_delivery_report",
    "glc_grafana_cloud_dashboard_configuration",
    "LTAIdentifier",
    "key-request-idempotency-0123456789abcdef",
    "curl -H 'X-Auth-Mode: bearer' https://x.test",
    "curl -H 'X-Token-Type: access' https://x.test",
    "curl -H 'X-Key-Id: 123' https://x.test",
    "curl -H 'X-Idempotency-Key: abc123' https://x.test",
    "X-Auth-Mode: bearer",
    "X-Request-Key: abc123",
  ]) {
    assert.equal(exported(user(text)), `# Secrets\n\n## You\n\n${text}\n`);
  }
});

test("redacts attached short-flag CLI password forms", () => {
  const md = exported(
    user("sshpass -phunter2 ssh host"),
    user("redis-cli -ahunter2 ping"),
    user("redis-cli --pass=hunter2 ping"),
    user("docker login -u me -phunter2 registry.test"),
    user("mysql -u root -p=secret appdb"),
  );
  assert.doesNotMatch(md, /hunter2|secret/);
  assert.match(md, /sshpass -p\[redacted\] ssh host/);
  assert.match(md, /redis-cli -a\[redacted\] ping/);
  assert.match(md, /redis-cli --pass=\[redacted\] ping/);
  assert.match(md, /docker login -u me -p\[redacted\] registry\.test/);
  assert.match(md, /mysql -u root -p=\[redacted\] appdb/);
});

test("redacts additional provider token shapes from the eval hygiene audit", () => {
  const md = exported(
    user(`replicate ${join("r8_", "abcdefghijklmnopqrstuvwxyz0123456789")}`),
    user(`figma ${join("figd_", "abcdefghijklmnopqrstuvwxyz0123456789")}`),
    user(
      `terraform ${join("atlasv1.", "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")}`,
    ),
    user(`pulumi ${join("pul-", "0123456789abcdef".repeat(2), "01234567")}`),
    user(`onepassword ${join("ops_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCd")}`),
    user(`mailgun ${join("key-", "0123456789abcdef".repeat(2))}`),
    user(`resend ${join("re_", "AbCdEfGhIjKlMnOpQrStUvWxYz012345")}`),
    user(`brevo ${join("xkeysib-", "0123456789abcdef".repeat(4), "-", "abcdefghijklmnop")}`),
    user(`tailscale ${join("tskey-auth-", "abcdefghijklmnopqrstuvwxyz012345")}`),
    user(`grafana ${join("glc_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789")}`),
    user(`alibaba ${join("LTAI", "5tAbCdEfGhIjKlMnOpQr")}`),
    user(`google-refresh ${join("1//0", "abcdefghijklmnopqrstuvwxyz0123456789")}`),
    user(`age ${join("AGE-SECRET-KEY-1", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".repeat(2))}`),
    user(`doppler-service ${join("dp.st.", "abcdefghijklmnopqrstuvwxyz0123456789ABCD")}`),
  );
  assert.doesNotMatch(
    md,
    /r8_abcdef|figd_abcdef|atlasv1\.abcdef|pul-0123|ops_AbCd|key-0123|re_AbCd|xkeysib-|tskey-auth-|glc_AbCd|LTAI5tAbCd|1\/\/0abcdef|AGE-SECRET-KEY-1|dp\.st\.abcdef/,
  );
});

test("stays linear with many quoted pairs on long single lines", () => {
  const pairs = Array.from({ length: 2000 }, (_, i) => `('token','v${i}')`).join(" ");
  const inputs = [
    ("a".repeat(50) + " ").repeat(4000) + pairs,
    JSON.stringify(Array.from({ length: 80000 }, (_, i) => "ab" + (i % 100))),
    "f( 'a', 'b' )".repeat(20000),
    '{"id":"..","name":".."}'.repeat(20000),
    "Authorization: x1, ".repeat(20000),
    "Authorization:".repeat(8000) + "x(",
    "sshpass ".repeat(8000) + "redis-cli ".repeat(8000) + "-p hunter2",
    "docker login ".repeat(8000) + "-p hunter2",
    "mysql ".repeat(8000) + "-phunter2",
  ];
  const started = Date.now();
  for (const input of inputs) exported(user(input));
  assert.ok(Date.now() - started < 3000);
});
