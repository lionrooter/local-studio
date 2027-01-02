import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  redactSecretLine as redactLogLine,
  redactSecrets as redactLogContent,
} from "../../../shared/contracts/secret-redaction";
import { primaryLogPathFor } from "../../../controller/src/core/log-files";

const ENV_KEYS = [
  "LOCAL_STUDIO_DATA_DIR",
  "LOCAL_STUDIO_DB_PATH",
  "LOCAL_STUDIO_MODELS_DIR",
  "LOCAL_STUDIO_HOST",
  "LOCAL_STUDIO_PORT",
  "LOCAL_STUDIO_INFERENCE_PORT",
  "LOCAL_STUDIO_MOCK_INFERENCE",
  "LOCAL_STUDIO_MOCK_MODEL_ID",
  "LOCAL_STUDIO_API_KEY",
  "PI_CODING_AGENT_DIR",
] as const;

let envSnapshot: Record<string, string | undefined>;
let tempDir: string;

beforeEach(() => {
  envSnapshot = Object.fromEntries(ENV_KEYS.map((key) => [key, process.env[key]]));
  tempDir = mkdtempSync(join(tmpdir(), "local-studio-log-redaction-"));
  Object.assign(process.env, {
    LOCAL_STUDIO_DATA_DIR: tempDir,
    LOCAL_STUDIO_DB_PATH: join(tempDir, "controller.db"),
    LOCAL_STUDIO_MODELS_DIR: join(tempDir, "models"),
    LOCAL_STUDIO_HOST: "127.0.0.1",
    LOCAL_STUDIO_PORT: "18080",
    LOCAL_STUDIO_INFERENCE_PORT: "65534",
    LOCAL_STUDIO_MOCK_INFERENCE: "true",
    LOCAL_STUDIO_MOCK_MODEL_ID: "mock-model",
    PI_CODING_AGENT_DIR: join(tempDir, "pi-agent"),
  });
  delete process.env.LOCAL_STUDIO_API_KEY;
});

afterEach(() => {
  for (const key of ENV_KEYS) {
    const value = envSnapshot[key];
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  rmSync(tempDir, { recursive: true, force: true });
});

describe("redactLogLine", () => {
  test("redacts Authorization Bearer tokens", () => {
    expect(redactLogLine("Authorization: Bearer sk-abc123xyz")).toBe(
      "Authorization: Bearer [redacted]",
    );
    expect(redactLogLine("authorization: bearer eyJhbGciOiJIUzI1NiJ9")).toBe(
      "authorization: bearer [redacted]",
    );
  });

  test("redacts X-Api-Key headers", () => {
    expect(redactLogLine("X-Api-Key: sk-test-key")).toBe("X-Api-Key: [redacted]");
    expect(redactLogLine("x-api-key: hf_secret_value")).toBe("x-api-key: [redacted]");
  });

  test("redacts HF token env assignments", () => {
    expect(redactLogLine("HF_TOKEN=hf_abcdef123456")).toBe("HF_TOKEN=[redacted]");
    expect(redactLogLine("HUGGING_FACE_HUB_TOKEN=hf_secret")).toBe(
      "HUGGING_FACE_HUB_TOKEN=[redacted]",
    );
    expect(redactLogLine('export HF_TOKEN="hf_quoted_token"')).toBe(
      'export HF_TOKEN=[redacted]',
    );
  });

  test("redacts OpenAI / Anthropic API key env assignments", () => {
    expect(redactLogLine("OPENAI_API_KEY=sk-openai-secret")).toBe(
      "OPENAI_API_KEY=[redacted]",
    );
    expect(redactLogLine("ANTHROPIC_API_KEY=sk-ant-secret")).toBe(
      "ANTHROPIC_API_KEY=[redacted]",
    );
  });

  test("redacts generic *_API_KEY and *_TOKEN env assignments", () => {
    expect(redactLogLine("MY_SERVICE_API_KEY=abc123")).toBe(
      "MY_SERVICE_API_KEY=[redacted]",
    );
    expect(redactLogLine("SESSION_TOKEN=xyz789")).toBe("SESSION_TOKEN=[redacted]");
  });

  test("redacts JSON-ish secret pairs", () => {
    expect(redactLogLine('{ "api_key": "sk-json-key" }')).toBe(
      '{ "api_key": "[redacted]" }',
    );
    expect(redactLogLine("{ 'token': 'secret-token' }")).toBe(
      "{ 'token': '[redacted]' }",
    );
    expect(redactLogLine('{"openai_api_key":"sk-123"}')).toBe(
      '{"openai_api_key":"[redacted]"}',
    );
  });

  test("redacts CLI flag secrets", () => {
    expect(redactLogLine("vllm serve --api-key sk-api-key-value")).toBe(
      "vllm serve --api-key [redacted]",
    );
    expect(redactLogLine("python -m vllm --hf-token hf_secret")).toBe(
      "python -m vllm --hf-token [redacted]",
    );
    expect(redactLogLine("cmd --token secret")).toBe("cmd --token [redacted]");
  });

  test("redacts URL query parameter secrets", () => {
    expect(redactLogLine("https://api.example.com/v1?api_key=sk-123&model=gpt4")).toBe(
      "https://api.example.com/v1?api_key=[redacted]&model=gpt4",
    );
    expect(redactLogLine("http://host/path?token=secret&other=value")).toBe(
      "http://host/path?token=[redacted]&other=value",
    );
  });

  test("redacts curl user flags, *_KEY_BASE env keys and unquoted secret assignments", () => {
    expect(redactLogLine("curl -u user:pass https://x")).toBe("curl -u [redacted] https://x");
    expect(redactLogLine("curl --user user:pass https://x")).toBe(
      "curl --user [redacted] https://x",
    );
    expect(redactLogLine("SECRET_KEY_BASE=abcdef123456")).toBe(
      "SECRET_KEY_BASE=[redacted]",
    );
    expect(redactLogLine("password: hunter2")).toBe("password: [redacted]");
    expect(redactLogLine("secret_key: abcdef123")).toBe("secret_key: [redacted]");
  });

  test("redacts quoted/bundled curl credentials and APIM key forms", () => {
    expect(redactLogLine("curl -u 'user:p@ss' https://x")).toBe("curl -u [redacted] https://x");
    expect(redactLogLine("curl -su user:pass https://x")).toBe("curl -su [redacted] https://x");
    expect(redactLogLine("curl -uuser:pass https://x")).toBe("curl -u[redacted] https://x");
    expect(redactLogLine("curl --proxy-user user:pass https://x")).toBe(
      "curl --proxy-user [redacted] https://x",
    );
    expect(redactLogLine("headers.set('Ocp-Apim-Subscription-Key', 'opaque-credential')")).toBe(
      "headers.set('Ocp-Apim-Subscription-Key', '[redacted]')",
    );
    expect(redactLogLine("https://x?subscription-key=opaque-credential&x=1")).toBe(
      "https://x?subscription-key=[redacted]&x=1",
    );
    expect(redactLogLine('api-key="opaque-credential"')).toBe("api-key=[redacted]");
    expect(redactLogLine("API-KEY=x")).toBe("API-KEY=[redacted]");
  });

  test("redacts YAML secret_key_base lines without touching prose or non-secret keys", () => {
    expect(redactLogLine("secret_key_base: abcdef123456")).toBe("secret_key_base: [redacted]");
    expect(redactLogLine("password: hunter 2 words")).toBe("password: [redacted]");
    for (const text of [
      "docker run -u 1000:1000 image",
      "sort -u file:line",
      "sort_key: created_at",
      "cache_key: user-1",
      "max_token: 4096",
      "Password: Must be at least 8 characters",
      "api-key: header used by the client",
    ]) {
      expect(redactLogLine(text)).toBe(text);
    }
  });

  test("redacts mixed-quote pair calls, curl continuations and YAML list or uppercase assignments", () => {
    expect(redactLogLine(`headers.set('x-api-key', "ab'cd")`)).toBe(
      `headers.set('x-api-key', "[redacted]")`,
    );
    expect(redactLogLine('curl -u user:"pa ss" https://x')).toBe("curl -u [redacted] https://x");
    expect(redactLogLine("- password: hunter")).toBe("- password: [redacted]");
    expect(redactLogLine("user: bob, password: hunter")).toBe("user: bob, password: [redacted]");
    expect(redactLogLine("GITHUB_TOKEN: abcdefgh")).toBe("GITHUB_TOKEN: [redacted]");
    expect(redactLogLine("curl -H api-key:abcdefgh")).toBe("curl -H api-key:[redacted]");
    expect(redactLogLine("Ocp-Apim-Subscription-Key: abcdef more")).toBe(
      "Ocp-Apim-Subscription-Key: [redacted]",
    );
  });

  test("keeps code-like YAML, prose and non-curl commands untouched", () => {
    for (const text of [
      `const SENSITIVE = ["password", "token", "secret"]`,
      "  password: string;",
      "  password: z.string().min(8),",
      "password: ${{ secrets.DB_PASSWORD }}",
      "Password: Enter it, then press OK.",
      "api-key = loadKey()",
      "wget -U agent:1.0 https://x",
      "docker run -u 1000:1000 curlimages/curl",
      "I ran curl earlier; then sort -u file:line",
    ]) {
      expect(redactLogLine(text)).toBe(text);
    }
  });

  test("redacts review regressions for unquoted values, setter calls and curl forms", () => {
    for (const [text, secret] of [
      ["password: hunter2.", "hunter2"],
      ["client_secret: abc123.defGHI", "abc123"],
      ["password: hunter2 # must rotate", "hunter2"],
      ["password: reset-hunter2", "reset-hunter2"],
      ["db_password: see-hunter2", "see-hunter2"],
      ["password: hunter2,", "hunter2"],
      ["password: P(ssw0rd", "ssw0rd"],
      [`form.append("password", "s3cret")`, "s3cret"],
      [`params.set("api_key", "s3cret")`, "s3cret"],
      [`localStorage.setItem("token", "s3cret")`, "s3cret"],
      ["curl -u 'admin:pa;ss' https://x", "pa;ss"],
      ["curl -u admin:pa|ss", "pa|ss"],
      ["/usr/bin/curl -u admin:pw", "admin:pw"],
      ["curl.exe -u admin:pw", "admin:pw"],
    ] as const) {
      expect(redactLogLine(text)).not.toContain(secret);
      expect(redactLogLine(text)).toContain("[redacted]");
    }
    for (const text of [
      "SORT_KEY: created_at",
      "PRIMARY_KEY: id",
      "MAX_TOKEN: 4096",
      "token: 1024",
      "const body = { password: userInput }",
      "token: await getToken()",
      "The token: field is documented",
    ]) {
      expect(redactLogLine(text)).toBe(text);
    }
  });

  test("redacts re-review regressions for pair calls, skip rules and prose tails", () => {
    for (const text of [
      `xhr.setRequestHeader("X-API-Key", "lowercaseonly")`,
      `res.setHeader("Authorization", "lowercaseonly")`,
      `req.header("x-api-key", "lowercaseonly")`,
      `["x-api-key", "lowercaseonly"]`,
      `new Headers([["authorization", "lowercaseonly"]])`,
      "api_key: 12345678901234567890",
      "access_token: 9876543210",
      "SECRET_KEY: 123456",
      "api_key: my_secret_password",
      "secret_key: correct_horse_battery",
      "token: correct_horse",
      "API_KEY: abc",
      "AUTH_TOKEN: xyz",
      "use password: hunterTwo to log in",
      "db_password: hunter2 # value is documented in wiki",
      "login with password: hunter2 which identifies you",
      "password: hunter2 # this is required",
      "password: must-have-1234",
      "password: required!X9",
      "password: click-clack99",
      "password: header-9xQ",
      "password: hunter(2)",
      "password: Summer(2024)",
    ]) {
      const out = redactLogLine(text);
      expect(out).toContain("[redacted]");
      expect(out).not.toMatch(/lowercaseonly|12345678901234567890|9876543210|my_secret_password|correct_horse|hunterTwo|hunter2|must-have-1234|required!X9|click-clack99|header-9xQ|hunter\(2\)|Summer\(2024\)/);
    }
    for (const text of [
      `i18n.add("password", "Password")`,
      `translations.set("token", "Token")`,
      `labels.put("secret", "Secret")`,
      "password: form.password,",
      "token: obj.value",
    ]) {
      expect(redactLogLine(text)).toBe(text);
    }
    expect(redactLogLine("C:\\Windows\\System32\\curl.exe -u admin:hunter2")).toBe(
      "C:\\Windows\\System32\\curl.exe -u [redacted]",
    );
    expect(redactLogContent("curl https://x \\\n  echo -u a:b\n")).toBe(
      "curl https://x \\\n  echo -u a:b\n",
    );
  });

  test("keeps code, type and prose bare Authorization values untouched", () => {
    for (const text of [
      "fetch(url, {headers: {Authorization: mySecretVar}})",
      "const headers = {Authorization: authHeader};",
      "  Authorization: getAuthHeader(),",
      "  authorization: req.headers.authorization,",
      "  authorization: string;",
      "Authorization: Bearer",
      "Authorization: Basic",
      "Authorization: None",
      "Authorization: required",
      "## Authorization: overview",
      "401 Unauthorized. Authorization: missing",
    ]) {
      expect(redactLogLine(text)).toBe(text);
    }
    expect(redactLogLine("Authorization: hunterTwoSecret")).toBe("Authorization: [redacted]");
  });

  test("keeps bare Authorization redaction idempotent and placeholders untouched", () => {
    for (const text of [
      "Authorization: [redacted]",
      "Authorization: ${TOKEN}",
      "-H \"Authorization: ${TOKEN}\"",
      "-H 'Authorization: {{api_key}}'",
      "Authorization: [hidden]",
    ]) {
      expect(redactLogLine(text)).toBe(text);
    }
    expect(redactLogLine(redactLogLine("Authorization: hunterTwoSecret"))).toBe(
      "Authorization: [redacted]",
    );
    expect(redactLogLine(redactLogLine("curl -H 'Authorization: hunterTwoSecret' https://x"))).toBe(
      "curl -H 'Authorization: [redacted]' https://x",
    );
  });

  test("redacts quoted Authorization values alongside braces and code keywords", () => {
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
      expect(redactLogLine(text)).toBe(expected);
    }
    const many = "Authorization: x1, ".repeat(40000);
    const started = Date.now();
    redactLogLine(many);
    expect(Date.now() - started).toBeLessThan(2000);
  });

  test("redacts quoted Authorization values after apostrophes and braces", () => {
    for (const [text, secret] of [
      [
        "Don't run `curl -H 'Authorization: hunterTwoSecret' -d '{\"a\":1}' https://x` in prod",
        "hunterTwoSecret",
      ],
      [
        "# don't forget: curl -H 'Authorization: hunterTwoSecret' -d '{\"a\":1}' https://x",
        "hunterTwoSecret",
      ],
      ["users' export: 'Authorization: hunterTwoSecret'", "hunterTwoSecret"],
      ["2026-12-22 INFO request {method: GET} Authorization: hunterTwoSecret", "hunterTwoSecret"],
      ["INFO export job headers Authorization: hunterTwoSecret", "hunterTwoSecret"],
    ] as const) {
      const out = redactLogLine(text);
      expect(out).toContain("[redacted]");
      expect(out).not.toContain(secret);
    }
    const colonRun = "Authorization:".repeat(8000) + "x(";
    const started = Date.now();
    redactLogLine(colonRun);
    expect(Date.now() - started).toBeLessThan(2000);
  });

  test("redacts colon-joined and over-512-character Authorization values", () => {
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
      const out = redactLogLine(text);
      expect(out).toContain("[redacted]");
      expect(out).not.toContain(secret);
    }
  });

  test("preserves ordinary log context", () => {
    const errorLine =
      "RuntimeError: CUDA out of memory. Tried to allocate 3.45 GiB. GPU 0 has 5.00 GiB total";
    expect(redactLogLine(errorLine)).toBe(errorLine);
  });

  test("preserves throughput metrics", () => {
    const metric = "llama-server: tokens per second = 42.5";
    expect(redactLogLine(metric)).toBe(metric);
  });

  test("preserves file paths without secret markers", () => {
    const path = "Loading model from /home/user/models/Llama-3.1-8B-Instruct-Q4_K_M.gguf";
    expect(redactLogLine(path)).toBe(path);
  });

  test("redacts secrets in a multi-token line while keeping context", () => {
    const line =
      "request failed Authorization: Bearer sk-leaked; retry with OPENAI_API_KEY=sk-other";
    expect(redactLogLine(line)).toBe(
      "request failed Authorization: Bearer [redacted]; retry with OPENAI_API_KEY=[redacted]",
    );
  });
});

describe("redactLogContent", () => {
  test("redacts secrets across multiple lines", () => {
    const content = "line1\nAuthorization: Bearer sk-abc\nline3\nHF_TOKEN=hf_123\n";
    expect(redactLogContent(content)).toBe(
      "line1\nAuthorization: Bearer [redacted]\nline3\nHF_TOKEN=[redacted]\n",
    );
  });
  test("redacts credentials on curl continuation lines", () => {
    expect(redactLogContent("curl https://x \\\n  -u user:pass\n")).toBe(
      "curl https://x \\\n  -u [redacted]\n",
    );
    expect(redactLogContent("curl -sS \\\n  https://x -u admin:pw\n")).toBe(
      "curl -sS \\\n  https://x -u [redacted]\n",
    );
  });
});

describe("GET /logs/:sessionId redaction", () => {
  test("returns redacted log lines without rewriting the file", async () => {
    const recipeId = "test-recipe";
    const logPath = primaryLogPathFor(tempDir, recipeId);
    writeFileSync(
      logPath,
      [
        "Starting model load",
        "Authorization: Bearer sk-live-token",
        "OPENAI_API_KEY=sk-openai-key",
        "CUDA out of memory",
      ].join("\n"),
      "utf8",
    );

    const [{ createAppContext }, { createApp }] = await Promise.all([
      import("../../../controller/src/app-context"),
      import("../../../controller/src/http/app"),
    ]);
    const context = createAppContext();
    const app = createApp(context);

    const response = await app.request(`/logs/${recipeId}`);
    expect(response.status).toBe(200);
    const body = await response.json();
    expect(body.logs).toEqual([
      "Starting model load",
      "Authorization: Bearer [redacted]",
      "OPENAI_API_KEY=[redacted]",
      "CUDA out of memory",
    ]);
    expect(body.content).toBe(body.logs.join("\n"));

    // Raw file on disk is unchanged.
    const raw = await Bun.file(logPath).text();
    expect(raw).toContain("sk-live-token");
    expect(raw).toContain("sk-openai-key");
  });
});

describe("redaction regression guards", () => {
  test("redacts header setters and APIM/apiKey/wget assignments", () => {
    for (const text of [
      `req.setHeader("api-key", "s3cret")`,
      `xhr.setRequestHeader("X-Api-Key", "s3cret")`,
      `req.header("x-api-key", "s3cret")`,
      `Header("Ocp-Apim-Subscription-Key", "s3cret")`,
      `with_header("api-key", "s3cret")`,
      "Ocp-Apim-Subscription-Key=abcd1234",
      'apiKey = "abcd1234"',
      "$env:AZURE_API_KEY = 'abcd1234'",
      "wget --http-password=secretpw https://x",
    ]) {
      const out = redactLogLine(text);
      expect(out).toContain("[redacted]");
      expect(out).not.toMatch(/s3cret|abcd1234|secretpw/);
    }
  });

  test("preserves separators, non-curl docker flags and code references", () => {
    expect(redactLogLine("curl -u user:pw; echo ok")).toBe("curl -u [redacted]; echo ok");
    expect(redactLogLine("curl -u user:pw && echo ok")).toBe("curl -u [redacted] && echo ok");
    expect(redactLogLine("docker run -u 1000:1000 /usr/bin/curl -u admin:pw")).toBe(
      "docker run -u 1000:1000 /usr/bin/curl -u [redacted]",
    );
    expect(redactLogLine("Password: 8 characters minimum")).toBe("Password: 8 characters minimum");
    expect(redactLogLine("Note: password: see docs")).toBe("Note: password: see docs");
    expect(redactLogLine("token: form.password")).toBe("token: form.password");
  });

  test("redacts round 6 proxy schemes, prose tails and split continuations", () => {
    for (const [text, secret] of [
      ["Proxy-Authorization: NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAA", "TlRMTVNTUAAB"],
      ["Proxy-Authorization: Negotiate YIIZhunterTwoSecretAbCdEfGh1234", "YIIZhunterTwoSecret"],
      ["Proxy-Authorization: ApiKey hunterTwoSecretValue1234", "hunterTwoSecretValue1234"],
      ["password: hunterTwoSecret is documented", "hunterTwoSecret"],
      ["password: Tr0ub4dor3 is listed in 1Password", "Tr0ub4dor3"],
      ["the password: click123 and token: hunterTwoSecret are listed", "hunterTwoSecret"],
      ["h.set?.('x-api-key','hunterTwoSecret')", "hunterTwoSecret"],
      ["h.set<string>('x-api-key','hunterTwoSecret')", "hunterTwoSecret"],
      ["Authorization: hunterTwoSecret", "hunterTwoSecret"],
      ["curl https://x -u \\\nadmin:SECRETPW", "SECRETPW"],
    ] as const) {
      const out = redactLogContent(text);
      expect(out).toContain("[redacted]");
      expect(out).not.toContain(secret);
    }
    expect(redactLogLine("Proxy-Authorization: Basic aHVudGVyOnR3bw==")).toBe(
      "Proxy-Authorization: Basic [redacted]",
    );
    expect(redactLogLine("The token: field is documented")).toBe("The token: field is documented");
    expect(redactLogContent("wget https://x \\\n--user=bob --http-password=SECRETPW")).toBe(
      "wget https://x \\\n--user=bob --http-password=[redacted]",
    );
    expect(redactLogContent("curl -s \\\nlocalhost -u admin:SECRETPW")).toBe(
      "curl -s \\\nlocalhost -u [redacted]",
    );
    expect(redactLogContent("curl https://x -u \\\nadmin:SECRETPW")).toBe(
      "curl https://x -u \\\n[redacted]",
    );
  });

  test("redacts only curl/wget JSON argv credentials", () => {
    expect(redactLogLine(`["curl", "-u", "user:pass"]`)).toBe(`["curl", "-u", "[redacted]"]`);
    expect(redactLogLine(`['curl', '-u', "user'x:pass"]`)).toBe(`['curl', '-u', "[redacted]"]`);
    expect(redactLogLine(`["wget", "-U", "Agent:1"]`)).toBe(`["wget", "-U", "Agent:1"]`);
    expect(redactLogLine(`["docker", "run", "-u", "1000:1000", "img"]`)).toBe(
      `["docker", "run", "-u", "1000:1000", "img"]`,
    );
  });

  test("redacts multiline YAML secret blocks and quoted secret fields", () => {
    const block = redactLogContent(
      "private_key: |\n  MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n  abcdefghijklmnop\nnext: ok\n",
    );
    expect(block).toBe("private_key: |\n  [redacted]\n  [redacted]\nnext: ok\n");
    const folded = redactLogContent("token: >\n  supersecrettokenvalue123\n");
    expect(folded).toBe("token: >\n  [redacted]\n");
    for (const text of [
      '{"private_key": "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"}',
      '{"passphrase": "hunter2secret"}',
      '{"credentials": "abcdef123456"}',
      '{"api_token": "abcdef123456"}',
      '{"aws_secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}',
      '{"signing_key": "abcdef123456"}',
    ]) {
      expect(redactLogLine(text)).toContain("[redacted]");
      expect(redactLogLine(text)).not.toMatch(/MIIEvQ|hunter2secret|abcdef123456|wJalrXUtnFEMI/);
    }
    expect(redactLogLine('{"reset_password":"Send email"}')).toBe(
      '{"reset_password":"Send email"}',
    );
  });

  test("redacts extended query params and provider token shapes", () => {
    const token = (...parts: string[]) => parts.join("");
    for (const [text, secret] of [
      ["https://x.test/cb?oauth_token=abc123secretvalue&x=1", "abc123secretvalue"],
      ["https://x.test/a?api_token=abc123secretvalue", "abc123secretvalue"],
      ["https://x.test/a?access_key=abc123secretvalue", "abc123secretvalue"],
      [token("dckr", "_pat_", "abcdefghijklmnopqrstuvwxyz123456"), "dckr_pat_"],
      [token("nf", "p_", "abcdefghijklmnopqrstuvwxyz1234567890"), "nfp_"],
      [token("GOCS", "PX-", "abcdefghijklmnopqrstuvwxyz1234"), "GOCSPX-"],
      [token("sq0", "atp-", "abcdefghijklmnopqrstuv"), "sq0atp-"],
    ] as const) {
      expect(redactLogLine(text)).not.toContain(secret);
      expect(redactLogLine(text)).toContain("[redacted]");
    }
  });

  test("redacts CLI password flags and standalone password env vars", () => {
    for (const text of [
      "PGPASSWORD=hunter2 psql -h db.internal",
      "SSHPASS=secretpass sshpass -e ssh host",
      "REDISCLI_AUTH=redispass redis-cli ping",
      "sshpass -p hunter2 ssh user@host",
      "sshpass -p 'secret pass' ssh user@host",
      "redis-cli -a hunter2 ping",
      "redis-cli --pass hunter2 ping",
      "docker login -u me -p hunter2 registry.test",
      "podman login -p hunter2 registry.test",
      "mysql -u root -phunter2 appdb",
      "mysqldump -u root -psecretpass appdb",
    ]) {
      expect(redactLogLine(text)).toContain("[redacted]");
    }
    expect(redactLogLine("PGPASSWORD=hunter2 psql")).not.toContain("hunter2");
    expect(redactLogLine("sshpass -p hunter2 ssh host")).toBe("sshpass -p [redacted] ssh host");
    expect(redactLogLine("redis-cli -a hunter2 ping")).toBe("redis-cli -a [redacted] ping");
    expect(redactLogLine("docker login -u me -p hunter2 registry.test")).toBe(
      "docker login -u me -p [redacted] registry.test",
    );
    expect(redactLogLine("mysql -u root -phunter2 appdb")).toBe("mysql -u root -p[redacted] appdb");
    expect(redactLogLine("mysql -u root -p appdb")).toBe("mysql -u root -p appdb");
  });

  test("redacts additional provider token shapes from the eval hygiene audit", () => {
    const token = (...parts: string[]) => parts.join("");
    for (const [text, secret] of [
      [token("r8_", "abcdefghijklmnopqrstuvwxyz0123456789"), "r8_abcdef"],
      [token("figd_", "abcdefghijklmnopqrstuvwxyz0123456789"), "figd_abcdef"],
      [token("atlasv1.", "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"), "atlasv1.abcdef"],
      [token("pul-", "0123456789abcdef".repeat(2), "01234567"), "pul-0123"],
      [token("ops_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCd"), "ops_AbCd"],
      [token("key-", "0123456789abcdef".repeat(2)), "key-0123"],
      [token("re_", "AbCdEfGhIjKlMnOpQrStUvWxYz012345"), "re_AbCd"],
      [token("xkeysib-", "0123456789abcdef".repeat(4), "-", "abcdefghijklmnop"), "xkeysib-"],
      [token("tskey-auth-", "abcdefghijklmnopqrstuvwxyz012345"), "tskey-auth-"],
      [token("glc_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"), "glc_AbCd"],
      [token("LTAI", "5tAbCdEfGhIjKlMnOpQr"), "LTAI5tAbCd"],
      [token("1//0", "abcdefghijklmnopqrstuvwxyz0123456789"), "1//0abcdef"],
      [token("AGE-SECRET-KEY-1", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".repeat(2)), "AGE-SECRET-KEY-1"],
      [token("dp.st.", "abcdefghijklmnopqrstuvwxyz0123456789ABCD"), "dp.st.abcdef"],
    ] as const) {
      expect(redactLogLine(text)).not.toContain(secret);
      expect(redactLogLine(text)).toContain("[redacted]");
    }
  });

  test("keeps short-prefix provider token lookalikes in prose and identifiers", () => {
    for (const text of [
      "ops_configuration_management_service_worker",
      "ops_team_dashboard_2027",
      "re_sendgrid_delivery_report",
      "re_install_package_manager_v2",
      "glc_grafana_cloud_dashboard_configuration",
      "LTAIdentifier",
      "key-request-idempotency-0123456789abcdef",
      "1//2 this is not a token",
    ]) {
      expect(redactLogLine(text)).toBe(text);
    }
  });

  test("keeps non-secret custom headers untouched in -H arguments and header lines", () => {
    for (const text of [
      "curl -H 'X-Auth-Mode: bearer' https://x.test",
      "curl -H 'X-Token-Type: access' https://x.test",
      "curl -H 'X-Key-Id: 123' https://x.test",
      "curl -H 'X-Signature-Version: 2' https://x.test",
      "curl -H 'X-Idempotency-Key: abc123' https://x.test",
      "X-Auth-Mode: bearer",
      "X-Token-Type: access",
      "X-Key-Id: 123",
      "X-Request-Key: abc123",
    ]) {
      expect(redactLogLine(text)).toBe(text);
    }
  });

  test("redacts attached short-flag CLI password forms", () => {
    expect(redactLogLine("sshpass -phunter2 ssh host")).toBe("sshpass -p[redacted] ssh host");
    expect(redactLogLine("redis-cli -ahunter2 ping")).toBe("redis-cli -a[redacted] ping");
    expect(redactLogLine("redis-cli --pass=hunter2 ping")).toBe(
      "redis-cli --pass=[redacted] ping",
    );
    expect(redactLogLine("docker login -u me -phunter2 registry.test")).toBe(
      "docker login -u me -p[redacted] registry.test",
    );
    expect(redactLogLine("podman login -phunter2 registry.test")).toBe(
      "podman login -p[redacted] registry.test",
    );
    expect(redactLogLine("mysql -u root -p=secret appdb")).toBe(
      "mysql -u root -p=[redacted] appdb",
    );
    expect(redactLogLine("mysqldump -psecretpass appdb")).toBe(
      "mysqldump -p[redacted] appdb",
    );
  });

  test("redacts CLI password flags in linear time on long repeated lines", () => {
    const line = "sshpass ".repeat(8000) + "redis-cli ".repeat(8000) + "-p hunter2";
    const started = Date.now();
    const out = redactLogLine(line);
    expect(Date.now() - started).toBeLessThan(3000);
    expect(out).toContain("[redacted]");
  });

  test("redacts inline x-*-token headers in -H arguments", () => {
    expect(redactLogLine("curl -H 'x-auth-token: abc123secret' https://x.test")).toBe(
      "curl -H 'x-auth-token: [redacted]' https://x.test",
    );
    expect(redactLogLine("curl -H 'x-session-key: abc123secret' https://x.test")).toBe(
      "curl -H 'x-session-key: [redacted]' https://x.test",
    );
  });
});
