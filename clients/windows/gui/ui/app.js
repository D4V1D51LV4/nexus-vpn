"use strict";
// NEXUS VPN — interface. Toda ação passa pelo serviço local (IPC); nada é simulado.

const T = window.__TAURI__;
async function call(method, path, body) {
  let r;
  if (T && T.core) {
    r = await T.core.invoke("ipc", { method, path, body: body === undefined ? null : body });
  } else {
    // modo desenvolvimento no navegador: ponte HTTP do nexus-svc (NEXUS_DEV_HTTP)
    const resp = await fetch("/ipc" + path, { method, headers: { "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
    const txt = await resp.text();
    let data; try { data = JSON.parse(txt); } catch { data = txt; }
    r = { status: resp.status, data };
  }
  if (r.status >= 300) {
    const msg = (r.data && r.data.error) || ("erro " + r.status);
    const e = new Error(msg); e.status = r.status; e.code = r.data && r.data.code; throw e;
  }
  return r.data;
}

const $ = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
function bytes(n) { const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0; n = Number(n) || 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return n.toFixed(i ? 1 : 0) + " " + u[i]; }
function dur(ms) { const s = Math.floor(ms / 1000), h = Math.floor(s / 3600), m = Math.floor(s % 3600 / 60); return h ? `${h}h ${m}min` : m ? `${m}min ${s % 60}s` : `${s}s`; }
const pathLabel = { direct: "Direta (P2P)", relay: "Relay", probing: "Conectando…", offline: "Offline" };
const osLabel = { windows: "Windows", android: "Android", linux: "Linux" };

function toast(msg, err) {
  const d = document.createElement("div"); d.className = "toast" + (err ? " err" : ""); d.textContent = msg;
  $("#toasts").appendChild(d); setTimeout(() => d.remove(), err ? 7000 : 4000);
}
async function notify(title, body) {
  if (localStorage.getItem("notify") === "0") return;
  try {
    if (T && T.notification) { await T.notification.sendNotification({ title, body }); return; }
    if (T && T.core) { await T.core.invoke("plugin:notification|notify", { options: { title, body } }); return; }
  } catch { /* sem permissão: cai no toast */ }
  toast(title + " — " + body);
}

// ---------- diálogo genérico ----------
function dialog(title, html, onOk, okLabel = "OK") {
  const dlg = $("#dlg");
  $("#dlg-title").textContent = title; $("#dlg-body").innerHTML = html; $("#dlg-error").textContent = "";
  $("#dlg-ok").textContent = okLabel; $("#dlg-ok").classList.toggle("hidden", !onOk);
  $("#dlg-cancel").textContent = onOk ? "Cancelar" : "Fechar";
  dlg.showModal();
  return new Promise((resolve) => {
    $("#dlg-form").onsubmit = async (ev) => {
      if (ev.submitter && ev.submitter.value === "cancel") { resolve(null); return; }
      if (!onOk) { resolve(null); return; }
      ev.preventDefault();
      try { $("#dlg-ok").disabled = true; const r = await onOk(); dlg.close(); resolve(r ?? true); }
      catch (e) { $("#dlg-error").textContent = e.message; }
      finally { $("#dlg-ok").disabled = false; }
    };
  });
}

// ---------- tema ----------
function applyTheme() {
  const t = localStorage.getItem("theme") || "system";
  const light = t === "light" || (t === "system" && matchMedia("(prefers-color-scheme: light)").matches);
  document.documentElement.classList.toggle("light", light);
}
applyTheme();
matchMedia("(prefers-color-scheme: light)").addEventListener("change", applyTheme);

// ---------- login ----------
let registerMode = false;
$("#l-toggle").onclick = () => {
  registerMode = !registerMode;
  $("#l-name-row").classList.toggle("hidden", !registerMode);
  $("#l-submit").textContent = registerMode ? "Criar conta" : "Entrar";
  $("#l-toggle").textContent = registerMode ? "Já tem conta? Entrar" : "Não tem conta? Criar conta";
  $("#login-sub").textContent = registerMode ? "Crie sua conta no servidor NEXUS." : "Entre na sua conta para conectar este computador.";
  $("#l-password").autocomplete = registerMode ? "new-password" : "current-password";
};
$("#login-form").onsubmit = async (ev) => {
  ev.preventDefault();
  $("#l-error").textContent = ""; $("#l-submit").disabled = true;
  const server = $("#l-server").value.trim();
  try {
    await call("POST", "/login", {
      server_url: server, email: $("#l-email").value.trim(), password: $("#l-password").value,
      totp: $("#l-totp").value.trim() || undefined, name: $("#l-name").value.trim() || undefined,
      device_name: $("#l-device").value.trim() || undefined, register: registerMode,
    });
    localStorage.setItem("server", server);
    $("#l-password").value = ""; $("#l-totp").value = "";
    await call("POST", "/connect");
    await refresh(true);
  } catch (e) {
    if (/autenticador/.test(e.message)) $("#l-totp-row").classList.remove("hidden");
    $("#l-error").textContent = e.message;
  } finally { $("#l-submit").disabled = false; }
};
$("#l-server").value = localStorage.getItem("server") || "";

// ---------- navegação ----------
let page = "home";
$$(".nav").forEach((b) => b.onclick = () => {
  $$(".nav").forEach((x) => x.classList.toggle("active", x === b));
  page = b.dataset.page;
  $$(".page").forEach((p) => p.classList.toggle("hidden", p.id !== "page-" + page));
  loadPage();
});
$("#btn-quit-ui").onclick = () => { if (T && T.core) T.core.invoke("quit_ui"); else window.close(); };

// ---------- estado ----------
let status = null, prevStatus = null;
const series = { rx: [], tx: [] };
const hist = JSON.parse(localStorage.getItem("history") || "[]");
function logHistory(text) {
  hist.unshift({ at: new Date().toISOString(), text }); hist.length = Math.min(hist.length, 200);
  localStorage.setItem("history", JSON.stringify(hist));
}

async function refresh(force) {
  let s;
  try { s = await call("GET", "/status"); }
  catch (e) {
    $("#view-login").classList.add("hidden"); $("#view-app").classList.remove("hidden");
    banner(e.message); return;
  }
  prevStatus = status; status = s;
  if (!s.logged_in) {
    $("#view-app").classList.add("hidden"); $("#view-login").classList.remove("hidden");
    if (s.server_url && !$("#l-server").value) $("#l-server").value = s.server_url;
    if (s.error) $("#l-error").textContent = s.error;
    return;
  }
  $("#view-login").classList.add("hidden"); $("#view-app").classList.remove("hidden");
  $("#who").textContent = `${s.email}\n${s.device_name}`;
  detectChanges();
  if (s.error) banner(s.error); else if (s.offline) banner("Servidor de controle inacessível: os túneis continuam com a última configuração válida.", true); else banner("");
  series.rx.push(s.rx_rate || 0); series.tx.push(s.tx_rate || 0);
  if (series.rx.length > 120) { series.rx.shift(); series.tx.shift(); }
  renderHome();
  if (page === "devices") renderPeers();
  if (page === "stats") renderStats();
  if (force) loadPage();
}

function banner(msg, warn) {
  const b = $("#banner"); b.textContent = msg; b.classList.toggle("hidden", !msg); b.classList.toggle("warn", !!warn);
}

function detectChanges() {
  if (!prevStatus) return;
  if (prevStatus.state !== status.state) {
    const label = { connected: "Conectado", disconnected: "Desconectado", connecting: "Conectando", error: "Erro" }[status.state] || status.state;
    logHistory("Estado: " + label + (status.error ? " — " + status.error : ""));
    if (status.state === "disconnected" || status.state === "error") notify("NEXUS VPN", label + (status.error ? ": " + status.error : ""));
  }
  const before = new Map((prevStatus.peers || []).map((p) => [p.device_id, p]));
  for (const p of status.peers || []) {
    const o = before.get(p.device_id);
    if (!o) continue;
    const wasOn = o.online && o.path !== "offline", isOn = p.online && p.path !== "offline";
    if (wasOn !== isOn) { logHistory(`${p.name} ficou ${isOn ? "online" : "offline"}`); notify("NEXUS VPN", `${p.name} ficou ${isOn ? "online" : "offline"}`); }
    if (o.path !== p.path && (p.path === "direct" || p.path === "relay")) logHistory(`${p.name}: caminho ${pathLabel[p.path]}`);
  }
}

function avgLatency(peers) {
  const l = peers.filter((p) => p.latency_ms > 0).map((p) => p.latency_ms);
  return l.length ? (l.reduce((a, b) => a + b, 0) / l.length).toFixed(1) + " ms" : "—";
}

function renderHome() {
  const s = status, on = s.state === "connected", busy = s.state === "connecting";
  const pw = $("#btn-power");
  pw.classList.toggle("on", on); pw.classList.toggle("busy", busy);
  pw.setAttribute("aria-label", on || busy ? "Desconectar" : "Conectar");
  $("#h-state").textContent = { connected: "Conectado", connecting: "Conectando…", error: "Erro", disconnected: "Desconectado" }[s.state] || s.state;
  const active = (s.networks || []).filter((n) => n.status === "active");
  $("#h-sub").textContent = on ? (active.length ? "Clique para desconectar" : "Conectado, mas este dispositivo ainda não está em nenhuma rede — vá em Redes.") : busy ? "Estabelecendo túnel…" : "Clique para conectar";
  $("#h-net").textContent = active.map((n) => n.name).join(", ") || "—";
  $("#h-ip").textContent = active.map((n) => n.ip).join(", ") || "—";
  const peers = s.peers || [];
  $("#h-online").textContent = `${s.online_peers} de ${peers.length}`;
  $("#h-lat").textContent = avgLatency(peers);
  $("#h-rx").textContent = bytes(s.rx_rate) + "/s"; $("#h-tx").textContent = bytes(s.tx_rate) + "/s";
  $("#h-time").textContent = on && s.since ? dur(Date.now() - new Date(s.since).getTime()) : "—";
  const d = peers.filter((p) => p.path === "direct").length, r = peers.filter((p) => p.path === "relay").length;
  $("#h-type").textContent = !on ? "—" : d && r ? `${d} P2P · ${r} Relay` : d ? "Direta (P2P)" : r ? "Relay" : "—";
  $("#h-peers").innerHTML = peers.length ? peers.map((p) => `
    <div class="peer"><div class="row between"><b>${esc(p.name)}</b><span class="pill ${p.path}">${pathLabel[p.path] || "—"}</span></div>
    <div class="mono small">${esc((p.ips || []).join(", "))}</div>
    <div class="small muted">${osLabel[p.os] || esc(p.os)} · ${p.latency_ms ? p.latency_ms.toFixed(1) + " ms" : "—"}</div></div>`).join("")
    : `<p class="muted">Nenhum outro dispositivo nas suas redes ainda. Convide alguém em <b>Redes → Copiar convite</b>.</p>`;
}

$("#btn-power").onclick = async () => {
  const on = status && (status.state === "connected" || status.state === "connecting");
  try { await call("POST", on ? "/disconnect" : "/connect"); await refresh(); }
  catch (e) { toast(e.message, true); }
};

// ---------- páginas ----------
async function loadPage() {
  try {
    if (page === "networks") await renderNetworks();
    if (page === "devices") { renderPeers(); await renderMyDevices(); }
    if (page === "stats") renderStats();
    if (page === "settings") await loadSettings();
    if (page === "diag") await loadDiag();
  } catch (e) { toast(e.message, true); }
}

async function renderNetworks() {
  const nets = await call("GET", "/api/v1/networks");
  const mine = new Map((status.networks || []).map((n) => [n.id, n]));
  $("#net-list").innerHTML = nets.length ? nets.map((n) => {
    const m = mine.get(n.id), admin = n.role === "owner" || n.role === "admin";
    return `<div class="netcard" data-id="${n.id}">
      <div class="row between"><div><b style="font-size:16px">${esc(n.name)}</b> <span class="pill">${esc({ owner: "Dono", admin: "Administrador", member: "Membro" }[n.role] || n.role)}</span>
        ${n.lan_discovery ? '<span class="pill">Jogos LAN</span>' : ""}</div>
        <div class="mono">${esc(n.cidr)}</div></div>
      <div class="muted small">${esc(n.description || "")}</div>
      <div class="small">${m ? `Este dispositivo: <b class="mono">${esc(m.ip)}</b> (${m.status === "active" ? "ativo" : m.status === "pending" ? "aguardando aprovação" : esc(m.status)})` : "Este dispositivo não está nesta rede."} · ${n.online_count} de ${n.device_count} online</div>
      <div class="actions">
        ${admin ? `<button class="btn primary small" data-act="invite">Copiar convite</button>` : ""}
        <button class="btn small" data-act="members">Participantes</button>
        ${admin ? `<button class="btn small" data-act="edit">Renomear / configurar</button>` : ""}
        ${m ? `<button class="btn small" data-act="leave">Sair da rede</button>` : ""}
        ${n.role === "owner" ? `<button class="btn danger small" data-act="delete">Excluir</button>` : ""}
      </div></div>`;
  }).join("") : `<p class="muted">Você ainda não participa de nenhuma rede. Crie uma ou entre com um código de convite.</p>`;
  $$("#net-list [data-act]").forEach((b) => b.onclick = () => netAction(b.dataset.act, nets.find((n) => n.id === b.closest(".netcard").dataset.id)));
}

async function netAction(act, n) {
  if (act === "invite") {
    await dialog("Novo convite — " + n.name, `
      <label>Validade (horas)<input id="i-hours" type="number" min="1" max="2160" value="24"></label>
      <label>Usos máximos (0 = ilimitado)<input id="i-uses" type="number" min="0" max="10000" value="1"></label>
      <label class="sw"><input type="checkbox" id="i-approval"><span>Exigir aprovação de um administrador</span></label>`, async () => {
      const inv = await call("POST", `/api/v1/networks/${n.id}/invites`, { expires_in_hours: +$("#i-hours").value, max_uses: +$("#i-uses").value, require_approval: $("#i-approval").checked });
      try { await navigator.clipboard.writeText(inv.code); } catch { }
      setTimeout(() => dialog("Convite criado", `<p>Envie este código para quem vai entrar na rede <b>${esc(n.name)}</b>. Ele aparece só agora; já foi copiado para a área de transferência.</p><div class="code">${esc(inv.code)}</div><p class="muted small">Válido até ${new Date(inv.expires_at).toLocaleString("pt-BR")}${inv.max_uses ? `, ${inv.max_uses} uso(s)` : ""}.</p>`), 50);
    }, "Gerar convite");
  }
  if (act === "members") {
    const ms = await call("GET", `/api/v1/networks/${n.id}/members`);
    const admin = n.role === "owner" || n.role === "admin";
    await dialog("Participantes — " + n.name, `<table class="table"><thead><tr><th>Dispositivo</th><th>IP</th><th>Estado</th>${admin ? "<th></th>" : ""}</tr></thead><tbody>
      ${ms.map((m) => `<tr data-dev="${m.device_id}"><td>${esc(m.device_name)}<div class="small muted">${osLabel[m.os] || esc(m.os)} ${m.user_email ? "· " + esc(m.user_email) : ""}</div></td>
      <td class="mono">${esc(m.ip)}</td><td>${m.status === "active" ? (m.online ? "online" : "offline") : m.status === "pending" ? "aguardando" : "bloqueado"}</td>
      ${admin ? `<td><button class="btn small" data-m="${m.status === "active" ? "block" : "approve"}">${m.status === "active" ? "Bloquear" : m.status === "pending" ? "Aprovar" : "Desbloquear"}</button>
      <button class="btn small" data-m="ip">IP</button> <button class="btn small danger" data-m="remove">Remover</button></td>` : ""}</tr>`).join("")}</tbody></table>`);
    return;
  }
  if (act === "edit") {
    await dialog("Configurar rede", `
      <label>Nome<input id="e-name" maxlength="64" value="${esc(n.name)}"></label>
      <label>Descrição<input id="e-desc" maxlength="500" value="${esc(n.description)}"></label>
      <label class="sw"><input type="checkbox" id="e-lan" ${n.lan_discovery ? "checked" : ""}><span>Descoberta LAN para jogos (replica broadcast/multicast UDP)</span></label>
      <label>Portas UDP da descoberta (vazio = todas; ex.: 27015, 7777)<input id="e-ports" value="${esc((n.lan_ports || []).join(", "))}"></label>
      <label class="sw"><input type="checkbox" id="e-appr" ${n.require_approval ? "checked" : ""}><span>Novos dispositivos precisam de aprovação</span></label>`, async () => {
      const ports = $("#e-ports").value.split(/[ ,;]+/).filter(Boolean).map(Number);
      if (ports.some((p) => !(p >= 1 && p <= 65535))) throw new Error("porta inválida");
      await call("PATCH", `/api/v1/networks/${n.id}`, { name: $("#e-name").value.trim(), description: $("#e-desc").value, lan_discovery: $("#e-lan").checked, lan_ports: ports, require_approval: $("#e-appr").checked });
      toast("Rede atualizada"); renderNetworks();
    }, "Salvar");
  }
  if (act === "leave") {
    await dialog("Sair da rede", `<p>Este dispositivo deixará a rede <b>${esc(n.name)}</b> e perderá o IP virtual dela.</p>`, async () => {
      await call("POST", "/leave", { network_id: n.id }); toast("Você saiu da rede"); renderNetworks();
    }, "Sair da rede");
  }
  if (act === "delete") {
    await dialog("Excluir rede", `<p>Isto remove a rede <b>${esc(n.name)}</b> para todos os participantes. Não pode ser desfeito.</p><label>Digite o nome da rede para confirmar<input id="d-confirm"></label>`, async () => {
      if ($("#d-confirm").value !== n.name) throw new Error("o nome não confere");
      await call("DELETE", `/api/v1/networks/${n.id}?confirm=true`); toast("Rede excluída"); renderNetworks();
    }, "Excluir definitivamente");
  }
}

// ações dentro do diálogo de participantes (delegação)
$("#dlg-body").addEventListener("click", async (ev) => {
  const b = ev.target.closest("[data-m]"); if (!b) return;
  ev.preventDefault();
  const dev = b.closest("tr").dataset.dev, netId = currentMembersNet;
  try {
    if (b.dataset.m === "block") await call("PATCH", `/api/v1/networks/${netId}/members/${dev}`, { status: "blocked" });
    if (b.dataset.m === "approve") await call("PATCH", `/api/v1/networks/${netId}/members/${dev}`, { status: "active" });
    if (b.dataset.m === "remove") { if (!confirm("Remover este dispositivo da rede?")) return; await call("DELETE", `/api/v1/networks/${netId}/members/${dev}`); }
    if (b.dataset.m === "ip") { const ip = prompt("Novo IP virtual (dentro da sub-rede):"); if (!ip) return; await call("PATCH", `/api/v1/networks/${netId}/members/${dev}`, { ip: ip.trim() }); }
    toast("Alteração aplicada"); $("#dlg").close(); renderNetworks();
  } catch (e) { $("#dlg-error").textContent = e.message; }
});
let currentMembersNet = null;
$("#net-list").addEventListener("click", (ev) => { const b = ev.target.closest("[data-act=members]"); if (b) currentMembersNet = b.closest(".netcard").dataset.id; }, true);

$("#btn-create-net").onclick = () => dialog("Criar rede", `
  <label>Nome<input id="n-name" maxlength="64" required placeholder="EMPRESA"></label>
  <label>Descrição<input id="n-desc" maxlength="500"></label>
  <label>Sub-rede (opcional; vazio = automática, ex.: 10.30.0.0/24)<input id="n-cidr" placeholder="automática"></label>
  <label class="sw"><input type="checkbox" id="n-lan"><span>Descoberta LAN para jogos</span></label>`, async () => {
  const name = $("#n-name").value.trim(); if (!name) throw new Error("informe o nome");
  const n = await call("POST", "/api/v1/networks", { name, description: $("#n-desc").value, cidr: $("#n-cidr").value.trim() || undefined, lan_discovery: $("#n-lan").checked });
  const inv = await call("POST", `/api/v1/networks/${n.id}/invites`, { expires_in_hours: 1, max_uses: 1 });
  await call("POST", "/join", { code: inv.code }); // o criador entra com este dispositivo
  toast(`Rede ${n.name} criada (${n.cidr})`); renderNetworks(); refresh();
}, "Criar");

$("#btn-join").onclick = () => dialog("Entrar com convite", `<label>Código do convite<input id="j-code" placeholder="NXS-XXXXX-XXXXX-XXXXX-XXXXX" required></label>`, async () => {
  const r = await call("POST", "/join", { code: $("#j-code").value });
  toast(r.status === "pending" ? `Pedido enviado à rede ${r.network_name}; aguarde aprovação.` : `Você entrou na rede ${r.network_name} com IP ${r.ip}`);
  renderNetworks(); refresh();
}, "Entrar");

function renderPeers() {
  const peers = status ? status.peers || [] : [];
  $("#peer-table").innerHTML = peers.map((p) => `<tr><td>${esc(p.name)}</td><td>${osLabel[p.os] || esc(p.os)}</td><td class="mono">${esc((p.ips || []).join(", "))}</td>
    <td>${p.online && p.path !== "offline" ? "online" : "offline"}</td><td>${p.latency_ms ? p.latency_ms.toFixed(1) + " ms" : "—"}</td>
    <td><span class="pill ${p.path}">${pathLabel[p.path] || "—"}</span></td><td>${bytes(p.rx_bytes)}</td><td>${bytes(p.tx_bytes)}</td></tr>`).join("") || `<tr><td colspan="8" class="muted">Nenhum dispositivo.</td></tr>`;
}

async function renderMyDevices() {
  const devs = await call("GET", "/api/v1/devices");
  $("#mydev-table").innerHTML = devs.filter((d) => !d.revoked).map((d) => `<tr data-id="${d.id}"><td>${esc(d.name)}${d.id === status.device_id ? ' <span class="pill">este</span>' : ""}</td>
    <td>${osLabel[d.os] || esc(d.os)}</td><td>${esc(d.client_version)}</td><td>${d.online ? "agora" : d.last_seen && !d.last_seen.startsWith("0001") ? new Date(d.last_seen).toLocaleString("pt-BR") : "—"}</td>
    <td>${(d.memberships || []).map((m) => esc(m.network_name) + " (" + esc(m.ip) + ")").join(", ")}</td>
    <td><button class="btn small" data-d="rename">Renomear</button> ${d.id !== status.device_id ? '<button class="btn small danger" data-d="revoke">Revogar</button>' : ""}</td></tr>`).join("");
  $$("#mydev-table [data-d]").forEach((b) => b.onclick = async () => {
    const id = b.closest("tr").dataset.id;
    try {
      if (b.dataset.d === "rename") { const n = prompt("Novo nome do dispositivo:"); if (!n) return; await call("PATCH", `/api/v1/devices/${id}`, { name: n.trim() }); }
      if (b.dataset.d === "revoke") { if (!confirm("Revogar este dispositivo? Ele perde o acesso imediatamente e precisará entrar de novo.")) return; await call("POST", `/api/v1/devices/${id}/revoke`); }
      toast("Feito"); renderMyDevices();
    } catch (e) { toast(e.message, true); }
  });
}

function renderStats() {
  const s = status || {};
  $("#s-rx").textContent = bytes(s.rx_bytes); $("#s-tx").textContent = bytes(s.tx_bytes);
  $("#s-lat").textContent = avgLatency(s.peers || []);
  const c = $("#chart"), g = c.getContext("2d"), W = c.width = c.clientWidth * devicePixelRatio, H = c.height = 240 * devicePixelRatio;
  g.clearRect(0, 0, W, H);
  const max = Math.max(1024, ...series.rx, ...series.tx);
  const css = getComputedStyle(document.documentElement);
  for (const [k, color] of [["rx", css.getPropertyValue("--acc")], ["tx", css.getPropertyValue("--acc2")]]) {
    g.strokeStyle = color.trim(); g.lineWidth = 2 * devicePixelRatio; g.beginPath();
    series[k].forEach((v, i) => { const x = W - (series[k].length - 1 - i) * (W / 119), y = H - 10 - (v / max) * (H - 30); i ? g.lineTo(x, y) : g.moveTo(x, y); });
    g.stroke();
  }
  g.fillStyle = css.getPropertyValue("--muted").trim(); g.font = `${12 * devicePixelRatio}px Segoe UI`; g.fillText("máx " + bytes(max) + "/s", 10, 18 * devicePixelRatio);
  $("#history").innerHTML = hist.map((h) => `<li><span class="muted small">${new Date(h.at).toLocaleString("pt-BR")}</span> — ${esc(h.text)}</li>`).join("") || '<li class="muted">Sem eventos ainda.</li>';
}

async function loadSettings() {
  const s = await call("GET", "/settings");
  $("#c-autoconnect").checked = s.auto_connect; $("#c-dns").checked = s.dns; $("#c-forcerelay").checked = s.force_relay;
  $("#c-mtu").value = s.mtu; $("#c-port").value = s.listen_port;
  $("#c-notify").checked = localStorage.getItem("notify") !== "0";
  $("#c-theme").value = localStorage.getItem("theme") || "system";
  if (T && T.core) { try { $("#c-autostart").checked = await T.core.invoke("plugin:autostart|is_enabled"); } catch { $("#c-autostart").disabled = true; } }
  else $("#c-autostart").disabled = true;
}
$("#btn-save-settings").onclick = async () => {
  try {
    await call("PUT", "/settings", { auto_connect: $("#c-autoconnect").checked, dns: $("#c-dns").checked, force_relay: $("#c-forcerelay").checked, mtu: +$("#c-mtu").value || 0, listen_port: +$("#c-port").value || 0 });
    localStorage.setItem("notify", $("#c-notify").checked ? "1" : "0");
    localStorage.setItem("theme", $("#c-theme").value); applyTheme();
    if (T && T.core && !$("#c-autostart").disabled) await T.core.invoke($("#c-autostart").checked ? "plugin:autostart|enable" : "plugin:autostart|disable");
    $("#settings-msg").textContent = "Salvo."; setTimeout(() => $("#settings-msg").textContent = "", 3000);
  } catch (e) { toast(e.message, true); }
};
$("#btn-update").onclick = async () => {
  $("#update-msg").textContent = "Verificando…";
  try {
    const u = await call("GET", "/update/check");
    if (!u.available) { $("#update-msg").textContent = `Você já tem a versão mais recente (${u.current}).`; return; }
    const ok = await dialog("Atualização disponível", `<p>Versão <b>${esc(u.version)}</b> (atual: ${esc(u.current)}).</p><p class="small muted">${esc(u.notes || "")}</p><p class="small">O pacote é verificado (SHA-256 e assinatura Ed25519) antes da instalação.</p>`, async () => { await call("POST", "/update/apply"); }, "Instalar agora");
    if (ok) $("#update-msg").textContent = "Instalando… a interface será reiniciada.";
  } catch (e) { $("#update-msg").textContent = e.message; }
};
$("#btn-rotate").onclick = () => dialog("Renovar chaves", "<p>Gera novas chaves WireGuard para este dispositivo e reconecta. Use se suspeitar que o computador foi comprometido.</p>", async () => { await call("POST", "/rotate-keys"); toast("Chaves renovadas"); }, "Renovar");
$("#btn-logout").onclick = () => dialog("Sair da conta", "<p>A VPN será desligada e este dispositivo será removido da conta e de todas as redes.</p>", async () => { await call("POST", "/logout"); await refresh(true); }, "Sair");

async function loadDiag() {
  const d = await call("GET", "/diagnostics");
  $("#diag").textContent = JSON.stringify(d, null, 2);
  $("#log").textContent = await call("GET", "/logs?lines=300");
  $("#log").scrollTop = 1e9;
}
$("#btn-refresh-log").onclick = loadDiag;
$("#btn-copy-diag").onclick = async () => { try { await navigator.clipboard.writeText($("#diag").textContent + "\n\n" + $("#log").textContent); toast("Relatório copiado"); } catch (e) { toast(e.message, true); } };

refresh(true);
setInterval(refresh, 1000);
