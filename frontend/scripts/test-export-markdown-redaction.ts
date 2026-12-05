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
