import assert from "node:assert/strict";
import { Script } from "node:vm";
import worker from "../workers/tongyi/src/worker.js";
import {
  dispatchPrimaryReservePayload,
  resolvePrimaryReserveDispatchUrl,
} from "../workers/tongyi/src/worker.js";

const serverUrls = [
  "http://82.156.80.161",
  "http://62.234.188.36",
  "http://101.43.25.136",
  "http://159.75.99.103",
  "http://101.42.141.248",
  "http://81.70.174.74",
  "http://152.136.125.182",
  "http://62.234.222.77",
];
const activePrimary = "http://81.70.174.74";
const originalFetch = globalThis.fetch;
const calls = [];

try {
  globalThis.fetch = async (url, options = {}) => {
    const requestUrl = String(url);
    calls.push({ url: requestUrl, options });
    const statusIndex = serverUrls.findIndex(
      baseUrl => requestUrl === `${baseUrl}/api/reserve-results/status`,
    );
    if (statusIndex >= 0) {
      return new Response(JSON.stringify({
        ok: true,
        enabled: serverUrls[statusIndex] === activePrimary,
        state: "active",
        primaryUrl: activePrimary,
      }), { status: 200 });
    }
    assert.equal(requestUrl, `${activePrimary}/api/internal/reserve-dispatch`);
    return new Response(JSON.stringify({
      ok: true,
      acknowledged: true,
      dispatchId: "virtual-dispatch-001",
    }), { status: 202 });
  };

  assert.equal(
    await resolvePrimaryReserveDispatchUrl(),
    `${activePrimary}/api/internal/reserve-dispatch`,
  );

  const payload = {
    dispatch_id: "virtual-dispatch-001",
    school_id: "virtual-school-001",
    users: [{
      id: "virtual-user-001",
      username: "virtual-account",
      password: "virtual-password",
      slots: [{ roomid: "virtual-room", seatid: "17", times: "08:00-12:00" }],
    }],
  };
  const result = await dispatchPrimaryReservePayload(
    { SERVER_DISPATCH_API_KEY: "virtual-api-key" },
    {
      dispatch_target: "server_relay",
      server_url: "http://62.234.188.36/dispatch",
      server_max_concurrency: 7,
    },
    payload,
    { dispatchUrl: `${activePrimary}/api/internal/reserve-dispatch` },
  );

  assert.equal(result.ok, true);
  assert.equal(result.status, 202);
  const dispatchCall = calls.at(-1);
  assert.equal(dispatchCall.url, `${activePrimary}/api/internal/reserve-dispatch`);
  assert.equal(dispatchCall.options.headers["X-API-Key"], "virtual-api-key");
  const requestBody = JSON.parse(dispatchCall.options.body);
  assert.equal(requestBody.dispatchTarget, "server_relay");
  assert.equal(requestBody.serverUrl, "http://62.234.188.36/dispatch");
  assert.deepEqual(requestBody.payload, payload);

  calls.length = 0;
  globalThis.fetch = async (url, options = {}) => {
    const requestUrl = String(url);
    calls.push({ url: requestUrl, options });
    if (serverUrls.some(baseUrl => requestUrl === `${baseUrl}/api/reserve-results/status`)) {
      return new Response(JSON.stringify({
        ok: true,
        enabled: requestUrl.startsWith(activePrimary),
        state: "active",
        primaryUrl: activePrimary,
      }), { status: 200 });
    }
    return new Response(JSON.stringify({
      ok: true,
      acknowledged: true,
      dispatchId: "virtual-both-dispatch-001",
    }), { status: 202 });
  };
  const bothResult = await dispatchPrimaryReservePayload(
    { SERVER_DISPATCH_API_KEY: "virtual-api-key", GH_TOKEN_A: "virtual-github-token" },
    {
      dispatch_target: "both",
      server_url: "http://62.234.188.36/dispatch",
      server_max_concurrency: 7,
      repo: "virtual-org/virtual-reserve",
      github_token_key: "a",
    },
    payload,
    { dispatchUrl: `${activePrimary}/api/internal/reserve-dispatch` },
  );
  assert.equal(bothResult.ok, true);
  const bothRequest = calls.at(-1);
  assert.equal(bothRequest.url, `${activePrimary}/api/internal/reserve-dispatch`);
  const bothBody = JSON.parse(bothRequest.options.body);
  assert.equal(bothBody.dispatchTarget, "both");
  assert.equal(bothBody.serverUrl, "http://62.234.188.36/dispatch");
  assert.equal(bothBody.githubToken, "virtual-github-token");
  assert.equal(bothBody.repo, "virtual-org/virtual-reserve");

  const schoolConfig = await (await worker.fetch(
    new Request("http://localhost/"),
    {},
    {},
  )).text();
  const inlineScripts = [...schoolConfig.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)]
    .map(match => match[1])
    .filter(source => source.trim());
  for (const [index, source] of inlineScripts.entries()) {
    new Script(source, { filename: `tongyi-inline-${index}.js` });
  }
  assert.match(schoolConfig, /编辑学校配置/);
  assert.match(schoolConfig, /school-config-section/);
  assert.match(schoolConfig, /school-config-panels/);
  assert.match(schoolConfig, /school-config-strategy-grid/);
  assert.match(schoolConfig, /主服务器直接分发到执行服务器/);
  assert.match(schoolConfig, /执行服务器与 GitHub Actions/);

  for (const path of [
    "/api/trigger/virtual-school-001",
    "/api/trigger/virtual-school-001/virtual-user-001",
    "/api/emergency-snapshot/dispatch-all",
  ]) {
    const blocked = await worker.fetch(new Request(`https://worker.test${path}`, {
      method: "POST",
      headers: { "X-API-Key": "virtual-admin-key" },
    }), {
      API_KEY: "virtual-admin-key",
      PRIMARY_TRIGGER_MODE: "legacy-worker",
      SEAT_KV: { get: async () => null },
    }, {});
    assert.equal(blocked.status, 410, `Worker must reject reservation trigger ${path}`);
    assert.match(await blocked.text(), /主服务器触发和分发/);
  }

  for (const fieldId of [
    "edit_school_name",
    "edit_school_repo",
    "edit_school_trigger",
    "edit_school_endtime",
    "edit_school_dispatch_target",
    "edit_school_fidEnc",
    "edit_school_plan_extract_max_hours",
    "edit_school_plan_extract_seat_page_id",
    "edit_strategy_mode",
    "edit_strategy_token_timeout",
  ]) {
    const field = schoolConfig.match(new RegExp(`<[^>]+id="${fieldId}"[^>]*>`))?.[0];
    assert.ok(field, `missing school config field ${fieldId}`);
    assert.doesNotMatch(field, /\breadonly\b|\bdisabled\b/);
  }
  assert.match(schoolConfig, /保存配置/);

  class MemoryKV {
    constructor(entries = []) {
      this.values = new Map(entries);
    }

    async get(key) {
      return this.values.get(key) ?? null;
    }

    async put(key, value) {
      this.values.set(key, String(value));
    }

    async delete(key) {
      this.values.delete(key);
    }
  }

  const existingSchool = {
    id: "virtual-school-edit-001",
    name: "旧学校名称",
    repo: "virtual-org/virtual-reserve",
    dispatch_target: "github",
    trigger_time: "09:30",
    endtime: "09:34:40",
    strategy: { mode: "C" },
  };
  const KV = new MemoryKV([
    [`school:${existingSchool.id}`, JSON.stringify(existingSchool)],
    ["meta:schools:full", JSON.stringify([existingSchool])],
  ]);
  const editResponse = await worker.fetch(new Request(
    `https://worker.test/api/school/${existingSchool.id}`,
    {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        "X-API-Key": "virtual-admin-key",
      },
      body: JSON.stringify({
        name: "已修改虚拟学校",
        trigger_time: "09:31",
        endtime: "09:35:40",
        dispatch_target: "both",
        fidEnc: "virtual-fid-enc",
        plan_extract_max_hours: 4.5,
        plan_extract_seat_page_id: "virtual-seat-page",
        strategy: { mode: "A", submit_mode: "burst" },
      }),
    },
  ), { API_KEY: "virtual-admin-key", SEAT_KV: KV }, {});
  const editedSchool = await editResponse.json();
  assert.equal(editResponse.status, 200);
  assert.equal(editedSchool.school.name, "已修改虚拟学校");
  assert.equal(editedSchool.school.trigger_time, "09:31");
  assert.equal(editedSchool.school.dispatch_target, "both");
  assert.equal(editedSchool.school.fidEnc, "virtual-fid-enc");
  assert.equal(editedSchool.school.plan_extract_max_hours, 4.5);
  assert.equal(editedSchool.school.plan_extract_seat_page_id, "virtual-seat-page");
  assert.deepEqual(editedSchool.school.strategy, { mode: "A", submit_mode: "burst" });
  assert.equal(JSON.parse(await KV.get(`school:${existingSchool.id}`)).trigger_time, "09:31");
  console.log("virtual school dispatch and editable school configuration checks passed");
} finally {
  globalThis.fetch = originalFetch;
}
