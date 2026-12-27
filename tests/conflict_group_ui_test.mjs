import assert from "node:assert/strict";
import vm from "node:vm";
import worker from "../workers/tongyi/src/worker.js";

const response = await worker.fetch(
  new Request("https://example.test/"),
  {},
  { waitUntil() {} },
);
const html = await response.text();
const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
assert.ok(scriptMatch, "admin client script should exist");

const app = { innerHTML: "" };
const storage = new Map();
const context = vm.createContext({
  console,
  Request,
  Response,
  URL,
  crypto,
  fetch,
  confirm: () => true,
  navigator: {},
  setTimeout,
  clearTimeout,
  setInterval: () => 0,
  clearInterval() {},
  localStorage: {
    getItem: key => storage.get(key) ?? null,
    setItem: (key, value) => storage.set(key, String(value)),
    removeItem: key => storage.delete(key),
  },
  document: {
    getElementById: id => id === "app" ? app : null,
    querySelectorAll: () => [],
  },
  window: {
    addEventListener() {},
  },
});
new vm.Script(scriptMatch[1]).runInContext(context);

const schools = [
  { id: "school-a", name: "学校 A", conflict_group: "2", trigger_time: "08:00", dispatch_target: "server_relay", server_url: "https://school-a.example.test/api" },
  { id: "school-b", name: "学校 B", conflict_group: "2", trigger_time: "09:00", repo: "owner/repo" },
  { id: "school-c", name: "学校 C", conflict_group: "other", trigger_time: "10:00" },
];
context.__schoolsJson = JSON.stringify(schools);
const sections = JSON.parse(vm.runInContext(`
  schools = JSON.parse(__schoolsJson);
  JSON.stringify(buildSchoolDisplaySections(schools));
`, context));
assert.equal(sections[0].key, "group:2");
assert.deepEqual(sections[0].schools.map(school => school.id), ["school-a", "school-b"]);
assert.equal(sections[1].key, "other");

const listHtml = vm.runInContext("renderSchoolList()", context);
assert.match(html, /\.school-list\{display:grid;grid-template-columns:repeat\(3,minmax\(0,1fr\)\)/);
assert.match(listHtml, /class="school-card conflict-group-total-card"/);
assert.match(listHtml, /2（总卡片）/);
assert.match(listHtml, /包含 2 所学校/);
assert.doesNotMatch(listHtml, /学校 ID:/);
assert.equal((listHtml.match(/class="conflict-group-school"/g) || []).length, 0);
assert.equal((listHtml.match(/class="school-section"/g) || []).length, 4);
assert.ok(listHtml.indexOf("2（总卡片）") < listHtml.indexOf("学校 A"));
assert.doesNotMatch(listHtml.slice(0, listHtml.indexOf("学校 A")), /正式开始:/);
assert.ok(listHtml.indexOf("学校 A") < listHtml.indexOf("学校 B"));
assert.equal((listHtml.match(/class="school-group-divider"/g) || []).length, 1);
assert.ok(listHtml.indexOf("学校 B") < listHtml.indexOf("school-group-divider"));
assert.ok(listHtml.indexOf("school-group-divider") < listHtml.indexOf("学校 C"));
assert.match(html, /\.school-group-divider\{grid-column:1\/-1;border-top:1px solid/);

const groupHtml = vm.runInContext(`
  currentConflictGroupKey = "group:2";
  currentConflictGroupSchools = schools.slice(0, 2);
  users = [{
    id: "user-a",
    phone: "17600000000",
    username: "测试用户",
    status: "active",
    schedule: {},
    __schoolId: "school-a",
    __schoolName: "学校 A",
    __school: schools[0]
  }];
  renderConflictGroupDetail();
`, context);
assert.match(groupHtml, /组内全部用户（1）/);
assert.match(groupHtml, /输入组内学校 ID/);
assert.match(groupHtml, /school-a/);
assert.match(groupHtml, /class="user-table-scroll(?:\s|")/);
assert.match(groupHtml, /class="user-table user-table-compact"/);
assert.match(groupHtml, /class="school-server-link" href="https:\/\/school-a\.example\.test\/admin\.html"[^>]*>school-a<\/a>/);
assert.match(html, /\.school-server-link\{color:#1677ff;[^}]*text-decoration:underline/);
assert.match(html, /\.user-table-compact \.actions\{flex-wrap:nowrap/);
assert.match(html, /\.user-table-compact \.pause-days-action\{flex:0 0 auto\}/);
assert.match(groupHtml, /pauseUserForDays\('user-a', 'school-a', 'school-a_user-a'\)/);
assert.doesNotMatch(groupHtml, /学校配置<\/span>/);
assert.doesNotMatch(html, /\.conflict-group-column\{/);

const schoolDetailHtml = vm.runInContext(`
  currentSchool = {
    id: "school-a",
    name: "学校 A",
    trigger_time: "08:00",
    endtime: "08:04:40",
    dispatch_target: "server_relay",
    server_url: "https://school-a.example.test/dispatch",
    server_max_concurrency: 7,
    has_server_api_key: true,
    strategy: {
      mode: "A",
      submit_mode: "burst",
      login_lead_seconds_range: [10, 14],
      slider_lead_seconds_range: [15000, 17000],
      first_submit_offset_range_ms: [5, 12],
      fast_probe_start_range_ms: [8, 16],
      pre_fetch_token_range_ms: [1200, 2400],
      token_fetch_delay_ms: 45,
      warm_connection_lead_ms: 2400,
      token_fetch_timeout_ms: 2830,
      fast_probe_timeout_ms: 2830,
      skip_first_seat_query: false
    }
  };
  users = [];
  renderSchoolDetail();
`, context);
assert.match(schoolDetailHtml, /触发与预约/);
assert.match(schoolDetailHtml, /主服务器 → 执行服务器/);
assert.match(schoolDetailHtml, /策略参数/);
assert.match(schoolDetailHtml, /10–14 秒/);
assert.match(schoolDetailHtml, /首抢查询座位/);
assert.match(schoolDetailHtml, /配置版本/);
assert.match(schoolDetailHtml, /id="edit-school-section-basic"/);
assert.match(schoolDetailHtml, /id="edit-school-section-strategy"/);
assert.match(schoolDetailHtml, /id="edit_school_plan_extract_max_hours"/);
assert.match(schoolDetailHtml, /id="edit_school_plan_extract_seat_page_id"/);
assert.match(schoolDetailHtml, /主服务器直接分发到执行服务器/);
assert.match(schoolDetailHtml, /执行服务器与 GitHub Actions/);
for (const fieldId of [
  "edit_school_name",
  "edit_school_dispatch_target",
  "edit_school_trigger",
  "edit_school_endtime",
  "edit_school_plan_extract_max_hours",
  "edit_strategy_mode",
  "edit_strategy_token_timeout",
]) {
  const field = schoolDetailHtml.match(new RegExp(`<[^>]+id="${fieldId}"[^>]*>`))?.[0];
  assert.ok(field, `school edit form is missing ${fieldId}`);
  assert.doesNotMatch(field, /\breadonly\b|\bdisabled\b/);
}

await vm.runInContext(`
  conflictGroupUsersCache.set("group:2", {
    cachedAt: Date.now(),
    users: [{
      id: "cached-user",
      phone: "17611111111",
      username: "缓存用户",
      status: "active",
      schedule: {},
      __schoolId: "school-a",
      __school: schools[0]
    }]
  });
  openConflictGroup("group:2");
`, context);
assert.match(app.innerHTML, /缓存用户/);
assert.equal(vm.runInContext("conflictGroupUsersLoading", context), false);

vm.runInContext("invalidateConflictGroupUsersCache()", context);
assert.equal(vm.runInContext("conflictGroupUsersCache.get('group:2').cachedAt", context), 0);
assert.equal(vm.runInContext("conflictGroupUsersCache.get('group:2').users[0].id", context), "cached-user");
