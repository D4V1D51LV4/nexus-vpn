"use strict";
// Painel NEXUS VPN — conversa só com a API REST do próprio servidor.
const $ = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = (t) => !t || String(t).startsWith("0001") ? "—" : new Date(t).toLocaleString("pt-BR");
function bytes(n) { const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; n = Number(n) || 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return n.toFixed(i ? 1 : 0) + " " + u[i]; }

let access = null, me = null;
async function api(method, path, body, retried) {
  const h = { "Content-Type": "application/json" };
  if (access) h.Authorization = "Bearer " + access;
  const r = await fetch(path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
  if (r.status === 401 && !retried && sessionStorage.getItem("rt")) {
    if (await refreshToken()) return api(method, path, body, true);
  }
  const txt = await r.text();
  let data = null; try { data = txt ? JSON.parse(txt) : null; } catch { data = txt; }
  if (!r.ok) { const e = new Error((data && data.error) || "erro " + r.status); e.code = data && data.code; e.status = r.status; throw e; }
  return data;
}
async function refreshToken() {
  try {
    const r = await fetch("/v1/auth/refresh", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ refresh_token: sessionStorage.getItem("rt") }) });
    if (!r.ok) throw 0;
    const t = await r.json(); setTokens(t); return true;
  } catch { setTokens(null); show("login"); return false; }
}
function setTokens(t) {
  if (!t) { access = null; me = null; sessionStorage.removeItem("rt"); return; }
  access = t.access_token; me = t.user; sessionStorage.setItem("rt", t.refresh_token);
}

function toast(m, err) { const d = document.createElement("div"); d.className = "toast" + (err ? " err" : ""); d.textContent = m; $("#toasts").appendChild(d); setTimeout(() => d.remove(), err ? 7000 : 3500); }
function show(v) { ["login", "forgot", "reset", "app"].forEach((x) => $("#v-" + x).classList.toggle("hidden", x !== v)); }
function dialog(title, html, onOk, okLabel = "OK") {
  $("#dlg-title").textContent = title; $("#dlg-body").innerHTML = html; $("#dlg-err").textContent = "";
  $("#dlg-ok").textContent = okLabel; $("#dlg-ok").classList.toggle("hidden", !onOk); $("#dlg-cancel").textContent = onOk ? "Cancelar" : "Fechar";
  $("#dlg").showModal();
  $("#dlg-form").onsubmit = async (ev) => {
    if (!onOk || (ev.submitter && ev.submitter.value === "cancel")) return;
    ev.preventDefault();
    try { $("#dlg-ok").disabled = true; await onOk(); $("#dlg").close(); } catch (e) { $("#dlg-err").textContent = e.message; } finally { $("#dlg-ok").disabled = false; }
  };
}
const confirmDo = (title, text, fn, label = "Confirmar") => dialog(title, `<p>${text}</p>`, async () => { await fn(); toast("Feito"); render(); }, label);

// ---------- autenticação ----------
$("#f-login").onsubmit = async (ev) => {
  ev.preventDefault(); $("#lg-err").textContent = "";
  try {
    const t = await api("POST", "/v1/auth/login", { email: $("#lg-email").value.trim(), password: $("#lg-pass").value, totp: $("#lg-totp").value.trim() || undefined });
    setTokens(t); $("#lg-pass").value = ""; $("#lg-totp").value = ""; enter();
  } catch (e) {
    if (e.code === "mfa_required") $("#lg-totp-row").classList.remove("hidden");
    $("#lg-err").textContent = e.message;
  }
};
$("#lg-forgot").onclick = () => show("forgot");
$$("[data-go=login]").forEach((b) => b.onclick = () => show("login"));
$("#f-forgot").onsubmit = async (ev) => {
  ev.preventDefault();
  try { const r = await api("POST", "/v1/auth/recover", { email: $("#fg-email").value.trim() }); $("#fg-msg").className = "ok"; $("#fg-msg").textContent = r.status; }
  catch (e) { $("#fg-msg").className = "error"; $("#fg-msg").textContent = e.message; }
};
$("#f-reset").onsubmit = async (ev) => {
  ev.preventDefault();
  if ($("#rs-pass").value !== $("#rs-pass2").value) { $("#rs-msg").textContent = "As senhas não conferem."; return; }
  try {
    await api("POST", "/v1/auth/reset", { token: location.hash.slice(7), new_password: $("#rs-pass").value });
    history.replaceState(null, "", location.pathname); toast("Senha alterada. Entre com a nova senha."); show("login");
  } catch (e) { $("#rs-msg").textContent = e.message; }
};
$("#btn-logout").onclick = async () => { try { await api("POST", "/v1/auth/logout"); } catch { } setTokens(null); show("login"); };

let tab = "me";
function enter() {
  show("app");
  $("#who").textContent = `${me.name || ""} ${me.email}${me.is_admin ? " (administrador)" : ""}`;
  $$(".nav.admin").forEach((b) => b.classList.toggle("hidden", !me.is_admin));
  tab = me.is_admin ? "dash" : "me";
  render();
}
$$(".nav").forEach((b) => b.onclick = () => { tab = b.dataset.tab; render(); });

async function render() {
  $$(".nav").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  const m = $("#main");
  try { m.innerHTML = await pages[tab](); bind[tab] && bind[tab](); }
  catch (e) { m.innerHTML = `<p class="error">${esc(e.message)}</p>`; }
}

const pages = {}, bind = {};
let cache = {};

pages.dash = async () => {
  const s = await api("GET", "/v1/admin/stats");
  const up = s.uptime_sec, h = Math.floor(up / 3600);
  return `<h2>Painel</h2><div class="cards">
    ${[["Usuários", s.users], ["Redes", s.networks], ["Dispositivos", s.devices], ["Online agora", s.devices_online], ["Sessões ativas", s.active_sessions], ["Servidor no ar", h + " h " + Math.floor(up % 3600 / 60) + " min"]]
      .map(([k, v]) => `<div class="card"><div class="k">${k}</div><div class="v">${esc(v)}</div></div>`).join("")}</div>
    <h3>Relays</h3><table><tr><th>ID</th><th>Região</th><th>Endereço</th><th>Estado</th><th>Clientes</th><th>Tráfego</th><th>Verificado</th></tr>
    ${(s.relays || []).map((r) => `<tr><td>${esc(r.id)}</td><td>${esc(r.region)}</td><td class="mono">${esc(r.addr)}</td>
      <td>${r.healthy ? '<span class="pill on">saudável</span>' : `<span class="pill off">falha</span> <span class="small muted">${esc(r.error || "")}</span>`}</td>
      <td>${r.clients}</td><td>${bytes(r.rx_bytes)} / ${bytes(r.tx_bytes)}</td><td>${fmt(r.checked_at)}</td></tr>`).join("") || '<tr><td colspan="7" class="muted">Nenhum relay configurado (NEXUS_RELAYS).</td></tr>'}</table>
    <p class="muted small">Versão do servidor ${esc(s.version)}. Métricas Prometheus em <span class="mono">/metrics</span>.</p>`;
};

pages.users = async () => {
  const l = cache.users = await api("GET", "/v1/admin/users");
  return `<h2>Usuários</h2><table><tr><th>Nome / e-mail</th><th>Criado</th><th>Último acesso</th><th>MFA</th><th>Estado</th><th></th></tr>
  ${l.map((u) => `<tr data-id="${u.id}"><td>${esc(u.name)}<div class="small muted">${esc(u.email)}</div></td><td>${fmt(u.created_at)}</td><td>${fmt(u.last_login_at)}</td>
    <td>${u.mfa_enabled ? "ativo" : "—"}</td><td>${u.disabled ? '<span class="pill off">bloqueado</span>' : '<span class="pill on">ativo</span>'} ${u.is_admin ? '<span class="pill">admin</span>' : ""}</td>
    <td class="row">${u.id === me.id ? '<span class="muted small">você</span>' : `
      <button class="btn small" data-a="toggle">${u.disabled ? "Desbloquear" : "Bloquear"}</button>
      <button class="btn small" data-a="admin">${u.is_admin ? "Remover admin" : "Tornar admin"}</button>`}
      <button class="btn small" data-a="reset">Link de nova senha</button></td></tr>`).join("")}</table>`;
};
bind.users = () => $$("#main [data-a]").forEach((b) => b.onclick = () => {
  const u = cache.users.find((x) => x.id === b.closest("tr").dataset.id);
  if (b.dataset.a === "toggle") confirmDo(u.disabled ? "Desbloquear usuário" : "Bloquear usuário", `${esc(u.email)} ${u.disabled ? "poderá entrar de novo" : "terá as sessões encerradas e os dispositivos desconectados"}.`, () => api("PATCH", `/v1/admin/users/${u.id}`, { disabled: !u.disabled }));
  if (b.dataset.a === "admin") confirmDo("Permissão de administrador", `${u.is_admin ? "Remover" : "Conceder"} acesso de administrador a ${esc(u.email)}?`, () => api("PATCH", `/v1/admin/users/${u.id}`, { is_admin: !u.is_admin }));
  if (b.dataset.a === "reset") dialog("Link de redefinição de senha", `<p>Gera um link de uso único, válido por 24 h, para ${esc(u.email)}. Entregue por um canal seguro.</p>`, async () => {
    const r = await api("POST", `/v1/admin/users/${u.id}/reset-link`);
    setTimeout(() => dialog("Link gerado", `<p>Válido por ${esc(r.expires_in)}. Ele não será mostrado de novo.</p><div class="code">${esc(r.link)}</div>`), 50);
  }, "Gerar link");
});

pages.nets = async () => {
  const l = cache.nets = await api("GET", "/v1/admin/networks");
  return `<h2>Redes</h2><table><tr><th>Nome</th><th>Sub-rede</th><th>Dispositivos</th><th>Opções</th><th>Estado</th><th></th></tr>
  ${l.map((n) => `<tr data-id="${n.id}"><td><b>${esc(n.name)}</b><div class="small muted">${esc(n.description)}</div></td><td class="mono">${esc(n.cidr)}</td>
    <td>${n.online_count} de ${n.device_count} online</td><td class="small">${n.lan_discovery ? "descoberta LAN" : ""} ${n.require_approval ? "· aprovação" : ""}</td>
    <td>${n.disabled ? '<span class="pill off">desativada</span>' : '<span class="pill on">ativa</span>'}</td>
    <td class="row"><button class="btn small" data-a="members">Participantes</button><button class="btn small" data-a="toggle">${n.disabled ? "Reativar" : "Desativar"}</button>
    <button class="btn small danger" data-a="del">Excluir</button></td></tr>`).join("") || '<tr><td colspan="6" class="muted">Nenhuma rede.</td></tr>'}</table>`;
};
bind.nets = () => $$("#main [data-a]").forEach((b) => b.onclick = async () => {
  const n = cache.nets.find((x) => x.id === b.closest("tr").dataset.id);
  if (b.dataset.a === "toggle") confirmDo(n.disabled ? "Reativar rede" : "Desativar rede", n.disabled ? `Os dispositivos de ${esc(n.name)} voltam a se comunicar.` : `Todos os túneis da rede ${esc(n.name)} são cortados até reativar.`, () => api("PATCH", `/v1/admin/networks/${n.id}`, { disabled: !n.disabled }));
  if (b.dataset.a === "del") dialog("Excluir rede", `<p>Remove ${esc(n.name)} para todos. Não pode ser desfeito.</p><label>Digite o nome da rede<input id="cf"></label>`, async () => {
    if ($("#cf").value !== n.name) throw new Error("o nome não confere");
    await api("DELETE", `/v1/admin/networks/${n.id}?confirm=true`); toast("Rede excluída"); render();
  }, "Excluir definitivamente");
  if (b.dataset.a === "members") {
    const ms = await api("GET", `/v1/admin/networks/${n.id}/members`);
    dialog("Participantes — " + n.name, `<table><tr><th>Dispositivo</th><th>Usuário</th><th>IP</th><th>Estado</th></tr>${ms.map((m) => `<tr><td>${esc(m.device_name)} <span class="small muted">${esc(m.os)}</span></td><td class="small">${esc(m.user_email)} (${esc(m.user_role)})</td><td class="mono">${esc(m.ip)}</td><td>${esc(m.status)}${m.online ? " · online" : ""}</td></tr>`).join("") || '<tr><td colspan="4" class="muted">Ninguém.</td></tr>'}</table>`);
  }
});

pages.devs = async () => {
  const l = cache.devs = await api("GET", "/v1/admin/devices");
  return `<h2>Dispositivos</h2><table><tr><th>Nome</th><th>Usuário</th><th>Sistema / versão</th><th>Redes</th><th>Último contato</th><th>Estado</th><th></th></tr>
  ${l.map((d) => `<tr data-id="${d.id}"><td>${esc(d.name)}</td><td class="small">${esc(d.user_email)}</td><td>${esc(d.os)} ${esc(d.client_version)}</td>
    <td class="small">${(d.memberships || []).map((m) => esc(m.network_name) + " " + esc(m.ip)).join("<br>")}</td>
    <td>${d.online ? '<span class="pill on">online</span>' : fmt(d.last_seen)}</td>
    <td>${d.revoked ? '<span class="pill off">revogado</span>' : d.blocked ? '<span class="pill off">bloqueado</span>' : "ativo"}</td>
    <td class="row">${d.revoked ? "" : `<button class="btn small" data-a="block">${d.blocked ? "Desbloquear" : "Bloquear"}</button><button class="btn small danger" data-a="revoke">Revogar</button>`}</td></tr>`).join("") || '<tr><td colspan="7" class="muted">Nenhum dispositivo.</td></tr>'}</table>`;
};
bind.devs = () => $$("#main [data-a]").forEach((b) => b.onclick = () => {
  const d = cache.devs.find((x) => x.id === b.closest("tr").dataset.id);
  if (b.dataset.a === "block") confirmDo(d.blocked ? "Desbloquear dispositivo" : "Bloquear dispositivo", `${esc(d.name)} ${d.blocked ? "volta a acessar as redes" : "perde o acesso às redes até ser desbloqueado"}.`, () => api("POST", `/v1/admin/devices/${d.id}/block`, { blocked: !d.blocked }));
  if (b.dataset.a === "revoke") confirmDo("Revogar dispositivo", `${esc(d.name)} perde o acesso definitivamente e precisará entrar de novo como um novo dispositivo.`, () => api("POST", `/v1/admin/devices/${d.id}/revoke`), "Revogar");
});

pages.sess = async () => {
  const l = cache.sess = await api("GET", "/v1/admin/sessions");
  return `<h2>Sessões ativas</h2><table><tr><th>Usuário</th><th>Início</th><th>Expira</th><th>IP</th><th>Aplicativo</th><th></th></tr>
  ${l.map((s) => `<tr data-id="${s.id}"><td>${esc(s.user_email)}</td><td>${fmt(s.created_at)}</td><td>${fmt(s.expires_at)}</td><td class="mono">${esc(s.ip)}</td><td class="small">${esc(s.user_agent)}</td>
    <td><button class="btn small danger" data-a="end">Encerrar</button></td></tr>`).join("")}</table>`;
};
bind.sess = () => $$("#main [data-a]").forEach((b) => b.onclick = () => confirmDo("Encerrar sessão", "O usuário precisará entrar de novo nesse aplicativo.", () => api("DELETE", `/v1/admin/sessions/${b.closest("tr").dataset.id}`)));

let auditOffset = 0;
pages.audit = async () => {
  const l = await api("GET", `/v1/admin/audit?limit=100&offset=${auditOffset}`);
  return `<h2>Auditoria</h2><p class="muted small">Ações administrativas e de segurança. Não contém senhas, tokens nem chaves.</p>
  <table><tr><th>Quando</th><th>Quem</th><th>Ação</th><th>Alvo</th><th>Detalhe</th><th>IP</th></tr>
  ${l.map((a) => `<tr><td class="small">${fmt(a.at)}</td><td class="small">${esc(a.actor || a.actor_id)}</td><td>${esc(a.action)}</td><td class="mono small">${esc(a.target)}</td><td class="small">${esc(a.detail)}</td><td class="mono small">${esc(a.ip)}</td></tr>`).join("") || '<tr><td colspan="6" class="muted">Sem registros.</td></tr>'}</table>
  <div class="row"><button class="btn" id="a-prev" ${auditOffset ? "" : "disabled"}>Mais recentes</button><button class="btn" id="a-next" ${l.length < 100 ? "disabled" : ""}>Mais antigos</button></div>`;
};
bind.audit = () => { $("#a-prev").onclick = () => { auditOffset = Math.max(0, auditOffset - 100); render(); }; $("#a-next").onclick = () => { auditOffset += 100; render(); }; };

pages.me = async () => {
  me = await api("GET", "/v1/me");
  const ss = cache.mysess = await api("GET", "/v1/me/sessions");
  return `<h2>Minha conta</h2><p>${esc(me.name)} — ${esc(me.email)}</p>
  <h3>Senha</h3><div class="row"><button class="btn" id="m-pass">Alterar senha</button></div>
  <h3>Verificação em duas etapas (TOTP)</h3>
  <p class="muted">${me.mfa_enabled ? "Ativa: o login pede o código do aplicativo autenticador." : "Desativada. Recomendado para administradores."}</p>
  <div class="row">${me.mfa_enabled ? '<button class="btn danger" id="m-mfa-off">Desativar</button>' : '<button class="btn primary" id="m-mfa-on">Ativar</button>'}</div>
  <h3>Sessões</h3><table><tr><th>Início</th><th>IP</th><th>Aplicativo</th><th></th></tr>
  ${ss.map((s) => `<tr data-id="${s.id}"><td>${fmt(s.created_at)}</td><td class="mono">${esc(s.ip)}</td><td class="small">${esc(s.user_agent)}</td><td>${s.current ? '<span class="pill on">esta</span>' : '<button class="btn small" data-a="end">Encerrar</button>'}</td></tr>`).join("")}</table>`;
};
bind.me = () => {
  $("#m-pass").onclick = () => dialog("Alterar senha", `<label>Senha atual<input id="p-old" type="password" autocomplete="current-password"></label><label>Nova senha (mínimo 10)<input id="p-new" type="password" autocomplete="new-password"></label>`, async () => {
    await api("POST", "/v1/me/password", { old_password: $("#p-old").value, new_password: $("#p-new").value }); toast("Senha alterada; as outras sessões foram encerradas.");
  }, "Alterar");
  const on = $("#m-mfa-on"), off = $("#m-mfa-off");
  if (on) on.onclick = async () => {
    const r = await api("POST", "/v1/me/mfa/setup");
    dialog("Ativar autenticador", `<p>No aplicativo autenticador (Google Authenticator, Aegis, 1Password…), adicione uma conta com esta chave:</p><div class="code">${esc(r.secret)}</div>
      <p class="small muted">Ou importe o endereço: <span class="mono">${esc(r.otpauth_uri)}</span></p><label>Código de 6 dígitos gerado<input id="mfa-code" inputmode="numeric" maxlength="6"></label>`, async () => {
      await api("POST", "/v1/me/mfa/enable", { code: $("#mfa-code").value.trim() }); toast("Verificação em duas etapas ativada"); render();
    }, "Confirmar");
  };
  if (off) off.onclick = () => dialog("Desativar autenticador", `<label>Código atual do autenticador<input id="mfa-code" inputmode="numeric" maxlength="6"></label>`, async () => {
    await api("POST", "/v1/me/mfa/disable", { code: $("#mfa-code").value.trim() }); toast("Desativada"); render();
  }, "Desativar");
  $$("#main [data-a=end]").forEach((b) => b.onclick = () => confirmDo("Encerrar sessão", "Esse aplicativo precisará entrar de novo.", () => api("DELETE", `/v1/me/sessions/${b.closest("tr").dataset.id}`)));
};

// ---------- início ----------
(async () => {
  if (location.hash.startsWith("#reset=")) { show("reset"); return; }
  if (sessionStorage.getItem("rt") && await refreshToken()) { enter(); return; }
  show("login");
})();
