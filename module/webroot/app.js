(function () {
  "use strict";

  const DATA_DIR = "/data/adb/dhcpv6_ng";
  const CTL = `${DATA_DIR}/scripts/dhcp6_ctl.sh`;
  const STATUS_FILE = `${DATA_DIR}/run/status.json`;
  const CONF_FILE = `${DATA_DIR}/dhcp6.conf`;
  const LOG_FILE = `${DATA_DIR}/run/dhcp6.log`;

  const hasKsu = Boolean(window.ksu && typeof window.ksu.exec === "function");
  let cbCounter = 0;
  let lastStatus = null;
  let statusFetchedAtMs = 0;
  let configDirty = false;
  let configLoadedFromDevice = false;
  let pollTimer = null;

  const DEMO_STATUS = {
    version: "2.0.1",
    pid: 18420,
    running: true,
    started_epoch: Math.floor(Date.now() / 1000) - 3672,
    updated_epoch: Math.floor(Date.now() / 1000),
    uptime_sec: 3672,
    wake_alarm_supported: true,
    udp546_holder: "NetworkStack (PID 1412)",
    active_sockets: 0,
    client_duid: "000100013079ab12021122334455",
    config: {
      interface_mode: "auto",
      interfaces: "wlan0",
      include_ethernet: 0,
      mode: "raw",
      probe_when_m0: "once",
      sync_android_route: 1,
      dns_mode: "auto",
      disable_captive_portal: 0,
      verbose: 0
    },
    interfaces: [
      {
        name: "wlan0",
        ifindex: 21,
        role: "wlan_sta",
        managed: true,
        up: true,
        running: true,
        lower_up: true,
        mac: "02:11:22:33:44:55",
        ssid: "Campus-IPv6",
        link_local: "fe80::11:22ff:fe33:4455",
        has_ipv4: true,
        slaac_addrs: ["2001:db8:100::1a2b:3c4d/64"],
        network_mode: "slaac_dhcpv6",
        state: "BOUND",
        transport: "none",
        android_table: 1021,
        default_route_ok: true,
        dns_nat_active: false,
        ra: {
          received: true,
          m_flag: true,
          o_flag: true,
          a_flag: true,
          has_rdnss: true,
          router_lifetime: 1800,
          router_ll: "fe80::1",
          last_seen_epoch: Math.floor(Date.now() / 1000) - 42
        },
        lease: {
          has_addr: true,
          addr: "2001:db8:100::42",
          plft: 1800,
          vlft: 3600,
          t1: 900,
          t2: 1440,
          infinite: false,
          rapid_commit: true,
          acquired_epoch: Math.floor(Date.now() / 1000) - 210,
          elapsed_sec: 210,
          t1_rem_sec: 690,
          t2_rem_sec: 1230,
          vlft_rem_sec: 3390,
          dns: ["2001:4860:4860::8888"],
          status_code: 0
        },
        stats: {
          tx_solicit: 1,
          tx_request: 0,
          tx_confirm: 0,
          tx_renew: 0,
          tx_rebind: 0,
          rx_advertise: 0,
          rx_reply: 1,
          ra_received: 3
        }
      },
      {
        name: "wlan1",
        ifindex: 22,
        role: "wlan_ap",
        managed: false,
        up: true,
        running: true,
        lower_up: true,
        mac: "02:11:22:33:44:56",
        ssid: "AndroidHotspot",
        link_local: "fe80::11:22ff:fe33:4456",
        has_ipv4: true,
        slaac_addrs: [],
        network_mode: "detecting",
        state: "IDLE",
        transport: "none",
        android_table: 0,
        default_route_ok: false,
        dns_nat_active: false,
        ra: { received: false, m_flag: false, o_flag: false, a_flag: false, has_rdnss: false, router_lifetime: 0, router_ll: "", last_seen_epoch: 0 },
        lease: { has_addr: false, addr: "", plft: 0, vlft: 0, t1: 0, t2: 0, infinite: false, rapid_commit: false, acquired_epoch: 0, elapsed_sec: 0, t1_rem_sec: 0, t2_rem_sec: 0, vlft_rem_sec: 0, dns: [], status_code: 0 },
        stats: { tx_solicit: 0, tx_request: 0, tx_confirm: 0, tx_renew: 0, tx_rebind: 0, rx_advertise: 0, rx_reply: 0, ra_received: 0 }
      },
      {
        name: "rmnet_data0",
        ifindex: 8,
        role: "cellular",
        managed: false,
        up: true,
        running: true,
        lower_up: true,
        mac: "00:00:00:00:00:00",
        ssid: "",
        link_local: "fe80::9988:7766",
        has_ipv4: true,
        slaac_addrs: ["240e:123:456::1"],
        network_mode: "slaac_only",
        state: "IDLE",
        transport: "none",
        android_table: 0,
        default_route_ok: false,
        dns_nat_active: false,
        ra: { received: false, m_flag: false, o_flag: false, a_flag: false, has_rdnss: false, router_lifetime: 0, router_ll: "", last_seen_epoch: 0 },
        lease: { has_addr: false, addr: "", plft: 0, vlft: 0, t1: 0, t2: 0, infinite: false, rapid_commit: false, acquired_epoch: 0, elapsed_sec: 0, t1_rem_sec: 0, t2_rem_sec: 0, vlft_rem_sec: 0, dns: [], status_code: 0 },
        stats: { tx_solicit: 0, tx_request: 0, tx_confirm: 0, tx_renew: 0, tx_rebind: 0, rx_advertise: 0, rx_reply: 0, ra_received: 0 }
      }
    ]
  };

  function $(id) {
    return document.getElementById(id);
  }

  function escapeHtml(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => {
      el.classList.add("hidden");
    }, 2400);
  }

  function copyText(text, label) {
    if (!text) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        () => showToast(`已复制${label || ""}`),
        () => showToast("复制失败")
      );
      return;
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand("copy");
      showToast(`已复制${label || ""}`);
    } catch (_) {
      showToast("复制失败");
    }
    document.body.removeChild(ta);
  }

  function execKsu(cmd) {
    return new Promise((resolve) => {
      if (!hasKsu) {
        resolve({ errno: 0, stdout: "", stderr: "" });
        return;
      }
      const cbName = `__dhcp6_cb_${++cbCounter}_${Date.now()}`;
      window[cbName] = function (errno, stdout, stderr) {
        try {
          delete window[cbName];
        } catch (_) {
          window[cbName] = undefined;
        }
        resolve({
          errno: Number(errno) || 0,
          stdout: String(stdout || ""),
          stderr: String(stderr || "")
        });
      };
      try {
        window.ksu.exec(cmd, JSON.stringify({}), cbName);
      } catch (err) {
        delete window[cbName];
        resolve({ errno: 1, stdout: "", stderr: String(err) });
      }
    });
  }

  function fmtDuration(sec) {
    const s = Math.max(0, Math.floor(Number(sec) || 0));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    if (h > 0) return `${h}h ${m}m ${r}s`;
    if (m > 0) return `${m}m ${r}s`;
    return `${r}s`;
  }

  function fmtEpoch(epoch) {
    if (!epoch) return "--";
    const d = new Date(Number(epoch) * 1000);
    return d.toLocaleTimeString([], { hour12: false });
  }

  function roleInfo(role) {
    switch (role) {
      case "wlan_sta": return { label: "WLAN 客户端", cls: "badge-info", reason: "" };
      case "ethernet": return { label: "有线以太网", cls: "badge-info", reason: "" };
      case "wlan_ap":  return { label: "WLAN 热点", cls: "badge-neutral", reason: "热点共享接口，已自动跳过" };
      case "wlan_p2p": return { label: "WLAN P2P", cls: "badge-neutral", reason: "直连/投屏接口，已自动跳过" };
      case "cellular": return { label: "蜂窝网络", cls: "badge-neutral", reason: "移动数据接口，已自动跳过" };
      default:         return { label: role || "未知", cls: "badge-neutral", reason: "未启用" };
    }
  }

  function netModeBadge(mode) {
    switch (mode) {
      case "slaac_dhcpv6":  return { label: "SLAAC + DHCPv6", cls: "badge-ok" };
      case "slaac_probing": return { label: "SLAAC (探测 DHCPv6)", cls: "badge-warn" };
      case "dhcpv6_only":   return { label: "DHCPv6 Only", cls: "badge-info" };
      case "slaac_only":    return { label: "SLAAC Only", cls: "badge-neutral" };
      case "ipv4_only":     return { label: "IPv4 Only", cls: "badge-neutral" };
      default:              return { label: "检测中", cls: "badge-warn" };
    }
  }

  function isUlaAddr(ip) {
    return /^[fF][cCdD][0-9a-fA-F]{0,2}:/.test(String(ip || ""));
  }

  function stateBadge(state) {
    switch (state) {
      case "BOUND":   return "badge-ok";
      case "RENEW":
      case "REBIND":
      case "CONFIRM":
      case "SOLICIT":
      case "REQUEST": return "badge-warn";
      case "DORMANT": return "badge-neutral";
      default:        return "badge-neutral";
    }
  }

  function renderInterfaceCard(iface, deltaSec) {
    const rInfo = roleInfo(iface.role);
    const nMode = netModeBadge(iface.network_mode);
    const sCls = stateBadge(iface.state);
    const ra = iface.ra || {};
    const lease = iface.lease || {};
    const stats = iface.stats || {};

    const linkBadge = iface.up && iface.lower_up
      ? '<span class="badge badge-ok">链路就绪</span>'
      : '<span class="badge badge-warn">未连接</span>';

    const transportLabel = iface.transport === "none"
      ? "已关闭（省电）"
      : iface.transport;

    const dnsList = (lease.dns && lease.dns.length) ? lease.dns.join(", ") : "--";
    const slaacHtml = (iface.slaac_addrs && iface.slaac_addrs.length)
      ? iface.slaac_addrs.map((entry) => {
          const s = String(entry || "");
          const ipOnly = s.includes("/") ? s.split("/")[0] : s;
          const display = s.includes("/") ? s : `${s}/64`;
          return `<button type="button" class="copy-chip mono" data-copy="${escapeHtml(ipOnly)}">${escapeHtml(display)}</button>`;
        }).join(" ")
      : '<span class="v mono">--</span>';

    let leaseHtml = "";
    if (lease.has_addr && lease.addr) {
      const vlft = Number(lease.vlft) || 0;
      const elapsed = Math.min(vlft || Number.MAX_SAFE_INTEGER, (Number(lease.elapsed_sec) || 0) + deltaSec);
      const t1Rem = lease.infinite ? 0 : Math.max(0, (Number(lease.t1_rem_sec) || 0) - deltaSec);
      const t2Rem = lease.infinite ? 0 : Math.max(0, (Number(lease.t2_rem_sec) || 0) - deltaSec);
      const expRem = lease.infinite ? 0 : Math.max(0, (Number(lease.vlft_rem_sec) || 0) - deltaSec);
      const pct = (!lease.infinite && vlft > 0)
        ? Math.min(100, Math.max(0, Math.round((elapsed / vlft) * 100)))
        : 100;

      const ulaTag = isUlaAddr(lease.addr) ? " · ULA" : "";
      leaseHtml = `
        <div class="lease-box" data-iface-lease="${escapeHtml(iface.name)}">
          <div class="kv">
            <span class="k">DHCPv6 /128 地址${ulaTag}${lease.rapid_commit ? " · Rapid Commit" : ""}</span>
            <button type="button" class="copy-chip mono" data-copy="${escapeHtml(lease.addr)}">${escapeHtml(lease.addr)}/128</button>
          </div>
          <div class="progress-track">
            <div class="progress-fill" style="width: ${pct}%"></div>
          </div>
          <div class="lease-times mono">
            <span>已过: <b class="js-elapsed">${fmtDuration(elapsed)}</b></span>
            <span>T1 续租: <b class="js-t1">${lease.infinite ? "forever" : fmtDuration(t1Rem)}</b></span>
            <span>T2 重绑: <b class="js-t2">${lease.infinite ? "forever" : fmtDuration(t2Rem)}</b></span>
            <span>到期: <b class="js-exp">${lease.infinite ? "forever" : fmtDuration(expRem)}</b></span>
          </div>
        </div>
      `;
    } else {
      const idleMsg = iface.state === "DORMANT"
        ? ((ra.received && ra.m_flag)
            ? "RA 宣告 M=1 但未收到 DHCPv6 响应，已关闭 Socket 进入静默省电状态（收到新 RA 或点击“续租 / 探测”时自动重试）。"
            : "当前网络无 DHCPv6 需求（M=0），客户端已进入零发包静默状态。")
        : "暂未获取 DHCPv6 /128 租约。";
      leaseHtml = `<div class="lease-box"><span class="hint">${idleMsg}</span></div>`;
    }

    return `
      <section class="card">
        <div class="card-header">
          <div>
            <h2>${escapeHtml(iface.name)}${iface.ssid ? ` · ${escapeHtml(iface.ssid)}` : ""}</h2>
            <span class="hint mono">MAC ${escapeHtml(iface.mac)} · ifindex ${iface.ifindex}</span>
          </div>
          <span class="badge ${sCls}">${escapeHtml(iface.state)}</span>
        </div>

        <div class="badge-row">
          <span class="badge ${rInfo.cls}">${escapeHtml(rInfo.label)}</span>
          <span class="badge ${nMode.cls}">${escapeHtml(nMode.label)}</span>
          ${linkBadge}
          <span class="badge ${ra.received ? "badge-info" : "badge-neutral"}">RA ${ra.received ? `M=${ra.m_flag ? 1 : 0} O=${ra.o_flag ? 1 : 0} A=${ra.a_flag ? 1 : 0}${ra.has_rdnss ? " RDNSS" : ""}` : "未收到"}</span>
        </div>

        <div class="kv-grid">
          <div class="kv">
            <span class="k">链路本地地址 (fe80)</span>
            <span class="v mono">${escapeHtml(iface.link_local || "--")}</span>
          </div>
          <div class="kv">
            <span class="k">传输 Socket</span>
            <span class="v mono">${escapeHtml(transportLabel)}</span>
          </div>
          <div class="kv">
            <span class="k">Android 路由表 / 默认路由</span>
            <span class="v mono">${iface.android_table > 0 ? `table ${iface.android_table}` : "--"} (${iface.default_route_ok ? "已就绪" : "未同步"})</span>
          </div>
          <div class="kv">
            <span class="k">IPv4 / DNS NAT</span>
            <span class="v mono">IPv4=${iface.has_ipv4 ? "有" : "无"} · NAT=${iface.dns_nat_active ? "已开启" : "未开启"}</span>
          </div>
          <div class="kv">
            <span class="k">SLAAC 全局地址</span>
            <div>${slaacHtml}</div>
          </div>
          <div class="kv">
            <span class="k">DHCPv6 DNS</span>
            <span class="v mono">${escapeHtml(dnsList)}</span>
          </div>
        </div>

        ${leaseHtml}

        <div class="stats-row mono">
          TX: SOL=${stats.tx_solicit || 0} REQ=${stats.tx_request || 0} CNF=${stats.tx_confirm || 0} REN=${stats.tx_renew || 0} REB=${stats.tx_rebind || 0} |
          RX: ADV=${stats.rx_advertise || 0} REP=${stats.rx_reply || 0} RA=${stats.ra_received || 0}
        </div>
      </section>
    `;
  }

  function renderStatus(data) {
    lastStatus = data;
    statusFetchedAtMs = Date.now();

    const pill = $("daemon-pill");
    const pillText = $("daemon-pill-text");
    const toggleBtn = $("btn-toggle");

    $("version-badge").textContent = `v${data.version || "2.0.1"}`;

    if (data.running) {
      pill.className = "status-pill status-running";
      pillText.textContent = "运行中";
      toggleBtn.textContent = "重启服务";
      toggleBtn.dataset.mode = "restart";
    } else {
      pill.className = "status-pill status-stopped";
      pillText.textContent = "已停止";
      toggleBtn.textContent = "启动服务";
      toggleBtn.dataset.mode = "start";
    }

    const alarmEl = $("meta-alarm");
    alarmEl.textContent = data.wake_alarm_supported ? "BOOTTIME_ALARM 唤醒" : "BOOTTIME 定时器";
    alarmEl.className = `badge ${data.wake_alarm_supported ? "badge-ok" : "badge-warn"}`;

    $("meta-pid-uptime").textContent = data.running
      ? `PID ${data.pid} · ${fmtDuration(data.uptime_sec)}`
      : "未运行";
    $("meta-udp546").textContent = data.udp546_holder || "--";
    $("meta-sockets").textContent = String(data.active_sockets ?? 0);
    $("meta-updated").textContent = fmtEpoch(data.updated_epoch);

    const duidBtn = $("btn-copy-duid");
    duidBtn.textContent = data.client_duid || "--";
    duidBtn.dataset.copy = data.client_duid || "";

    const ifaces = Array.isArray(data.interfaces) ? data.interfaces : [];
    const managed = ifaces.filter((i) => i.managed);
    const skipped = ifaces.filter((i) => !i.managed);

    const managedList = $("managed-ifaces-list");
    if (!data.running) {
      managedList.innerHTML = `
        <section class="card">
          <p class="hint" style="margin:0;">守护进程当前未运行，启动服务后将自动检测并接管活跃接口。</p>
        </section>
      `;
    } else if (managed.length === 0) {
      managedList.innerHTML = `
        <section class="card">
          <p class="hint" style="margin:0;">当前没有已连接或受管的活跃 WLAN / 以太网接口。</p>
        </section>
      `;
    } else {
      managedList.innerHTML = managed.map((i) => renderInterfaceCard(i, 0)).join("");
    }

    const skippedSec = $("skipped-section");
    const skippedList = $("skipped-ifaces-list");
    if (skipped.length > 0) {
      skippedSec.classList.remove("hidden");
      $("skipped-count").textContent = String(skipped.length);
      skippedList.innerHTML = skipped.map((i) => {
        const ri = roleInfo(i.role);
        const extra = i.ssid ? ` (${escapeHtml(i.ssid)})` : "";
        return `
          <div class="skipped-item">
            <div>
              <strong class="mono">${escapeHtml(i.name)}</strong>${extra}
              <div class="hint">${escapeHtml(ri.reason)}</div>
            </div>
            <span class="badge ${ri.cls}">${escapeHtml(ri.label)}</span>
          </div>
        `;
      }).join("");
    } else {
      skippedSec.classList.add("hidden");
      skippedList.innerHTML = "";
    }

    if (!configDirty && data.config) {
      populateConfigForm(data.config);
    }
  }

  function populateConfigForm(cfg) {
    $("cfg-iface-mode").value = cfg.interface_mode === "custom" ? "custom" : "auto";
    $("cfg-interfaces").value = cfg.interfaces || "wlan0";
    $("cfg-include-eth").checked = Boolean(Number(cfg.include_ethernet));
    $("cfg-mode").value = cfg.mode === "auto" ? "auto" : "raw";
    $("cfg-probe-m0").value = cfg.probe_when_m0 === "strict" ? "strict" : "once";
    $("cfg-dns-mode").value = ["auto", "always", "off"].includes(cfg.dns_mode) ? cfg.dns_mode : "auto";
    $("cfg-sync-route").checked = Number(cfg.sync_android_route ?? 1) !== 0;
    $("cfg-captive").checked = Boolean(Number(cfg.disable_captive_portal));
    $("cfg-verbose").checked = Boolean(Number(cfg.verbose));
    updateCustomIfacesVisibility();
  }

  function updateCustomIfacesVisibility() {
    const isCustom = $("cfg-iface-mode").value === "custom";
    $("cfg-custom-ifaces-wrap").classList.toggle("hidden", !isCustom);
  }

  function tickLeaseCountdowns() {
    if (!lastStatus || !lastStatus.running || !Array.isArray(lastStatus.interfaces)) return;
    const deltaSec = Math.max(0, Math.floor((Date.now() - statusFetchedAtMs) / 1000));
    lastStatus.interfaces.forEach((iface) => {
      if (!iface.managed || !iface.lease || !iface.lease.has_addr) return;
      const escName = (window.CSS && typeof window.CSS.escape === "function")
        ? window.CSS.escape(iface.name)
        : iface.name;
      const box = document.querySelector(`[data-iface-lease="${escName}"]`);
      if (!box) return;

      const lease = iface.lease;
      const vlft = Number(lease.vlft) || 0;
      const elapsed = Math.min(vlft || Number.MAX_SAFE_INTEGER, (Number(lease.elapsed_sec) || 0) + deltaSec);
      const elapsedEl = box.querySelector(".js-elapsed");
      if (elapsedEl) elapsedEl.textContent = fmtDuration(elapsed);

      if (!lease.infinite) {
        const t1 = Math.max(0, (Number(lease.t1_rem_sec) || 0) - deltaSec);
        const t2 = Math.max(0, (Number(lease.t2_rem_sec) || 0) - deltaSec);
        const exp = Math.max(0, (Number(lease.vlft_rem_sec) || 0) - deltaSec);
        const t1El = box.querySelector(".js-t1");
        const t2El = box.querySelector(".js-t2");
        const expEl = box.querySelector(".js-exp");
        const barEl = box.querySelector(".progress-fill");
        if (t1El) t1El.textContent = fmtDuration(t1);
        if (t2El) t2El.textContent = fmtDuration(t2);
        if (expEl) expEl.textContent = fmtDuration(exp);
        if (barEl && vlft > 0) {
          barEl.style.width = `${Math.min(100, Math.round((elapsed / vlft) * 100))}%`;
        }
      }
    });
  }

  async function fetchStatus(triggerSignal) {
    if (!hasKsu) {
      renderStatus(DEMO_STATUS);
      return;
    }
    const prefix = triggerSignal ? `${CTL} refresh >/dev/null 2>&1; ` : "";
    const cmd = `${prefix}PID=$(cat "${DATA_DIR}/run/dhcp6na.pid" 2>/dev/null); ALIVE=0; if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null && grep -q "^dhcp6na" "/proc/$PID/comm" 2>/dev/null; then ALIVE=1; fi; echo "__ALIVE__=$ALIVE"; cat "${STATUS_FILE}" 2>/dev/null`;
    const res = await execKsu(cmd);
    const lines = res.stdout.split("\n");
    let alive = false;
    if (lines[0] && lines[0].startsWith("__ALIVE__=")) {
      alive = lines[0].trim() === "__ALIVE__=1";
      lines.shift();
    }
    const rawJson = lines.join("\n").trim();
    if (rawJson) {
      try {
        const parsed = JSON.parse(rawJson);
        if (parsed.config) {
          configLoadedFromDevice = true;
        }
        if (!alive) {
          parsed.interfaces = [];
          parsed.active_sockets = 0;
        }
        parsed.running = alive;
        renderStatus(parsed);
        return;
      } catch (_) {}
    }
    renderStatus({
      version: "2.0.1",
      pid: 0,
      running: alive,
      started_epoch: 0,
      updated_epoch: Math.floor(Date.now() / 1000),
      uptime_sec: 0,
      wake_alarm_supported: false,
      udp546_holder: "--",
      active_sockets: 0,
      client_duid: "",
      config: lastStatus?.config || null,
      interfaces: []
    });
    if (hasKsu && !configDirty && !configLoadedFromDevice) {
      await loadConfigDirectly(true);
    }
  }

  async function fetchLogs() {
    if (!hasKsu) {
      $("log-box").textContent = [
        "2026-12-16 16:10:01 [dhcp6na] Daemon v2.0.1 started (mode=raw, iface_mode=auto, alarm=BOOTTIME_ALARM, udp546=NetworkStack (PID 1412))",
        "2026-12-16 16:10:02 [dhcp6na] wlan0: RA received (M=1 O=1 A=1 RDNSS=1 lft=1800)",
        "2026-12-16 16:10:02 [dhcp6na] wlan0: Lease bound: 2001:db8:100::42 (plft=1800s, vlft=3600s, t1=900s, t2=1440s, rapid-commit)"
      ].join("\n");
      return;
    }
    const res = await execKsu(`tail -n 80 "${LOG_FILE}" 2>/dev/null`);
    $("log-box").textContent = res.stdout.trim() || "(暂无日志)";
    $("log-box").scrollTop = $("log-box").scrollHeight;
  }

  async function loadConfigDirectly(silent) {
    if (!hasKsu) {
      populateConfigForm(DEMO_STATUS.config);
      configDirty = false;
      configLoadedFromDevice = true;
      return;
    }
    const res = await execKsu(`cat "${CONF_FILE}" 2>/dev/null`);
    const map = {};
    res.stdout.split("\n").forEach((line) => {
      const clean = line.trim();
      if (!clean || clean.startsWith("#")) return;
      const eq = clean.indexOf("=");
      if (eq < 0) return;
      const k = clean.slice(0, eq).trim();
      let v = clean.slice(eq + 1).trim();
      if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) {
        v = v.slice(1, -1);
      }
      map[k] = v;
    });
    populateConfigForm({
      interface_mode: map.INTERFACE_MODE || "auto",
      interfaces: map.INTERFACES || "wlan0",
      include_ethernet: Number(map.INCLUDE_ETHERNET || 0),
      mode: map.MODE || "raw",
      probe_when_m0: map.PROBE_WHEN_M0 || "once",
      dns_mode: map.DNS_MODE || (map.ENABLE_DNS_NAT === "1" ? "always" : "auto"),
      sync_android_route: Number(map.SYNC_ANDROID_ROUTE ?? 1),
      disable_captive_portal: Number(map.DISABLE_CAPTIVE_PORTAL || 0),
      verbose: Number(map.VERBOSE || 0)
    });
    if (res.errno === 0) {
      configLoadedFromDevice = true;
    }
    configDirty = false;
    if (!silent) {
      showToast("已读取当前配置文件");
    }
  }

  async function saveConfig(e) {
    e.preventDefault();
    const ifaceMode = $("cfg-iface-mode").value === "custom" ? "custom" : "auto";
    let ifaces = $("cfg-interfaces").value.trim().replace(/\s+/g, " ");
    if (!ifaces) ifaces = "wlan0";
    if (!/^[A-Za-z0-9_.\-: ]+$/.test(ifaces)) {
      showToast("接口名包含非法字符");
      return;
    }

    const lines = [
      "# DHCPv6 Client NG Configuration",
      `INTERFACE_MODE="${ifaceMode}"`,
      `INTERFACES="${ifaces}"`,
      `INCLUDE_ETHERNET="${$("cfg-include-eth").checked ? "1" : "0"}"`,
      `MODE="${$("cfg-mode").value === "auto" ? "auto" : "raw"}"`,
      `PROBE_WHEN_M0="${$("cfg-probe-m0").value === "strict" ? "strict" : "once"}"`,
      `SYNC_ANDROID_ROUTE="${$("cfg-sync-route").checked ? "1" : "0"}"`,
      `DNS_MODE="${["auto", "always", "off"].includes($("cfg-dns-mode").value) ? $("cfg-dns-mode").value : "auto"}"`,
      `DISABLE_CAPTIVE_PORTAL="${$("cfg-captive").checked ? "1" : "0"}"`,
      `VERBOSE="${$("cfg-verbose").checked ? "1" : "0"}"`,
      ""
    ];
    const confText = lines.join("\n");

    if (!hasKsu) {
      configDirty = false;
      showToast("预览模式：配置已校验");
      return;
    }

    const b64 = btoa(confText);
    const btn = $("btn-save-cfg");
    btn.disabled = true;
    const cmd = `printf '%s' '${b64}' | base64 -d > "${CONF_FILE}.tmp" && chmod 0644 "${CONF_FILE}.tmp" && mv -f "${CONF_FILE}.tmp" "${CONF_FILE}" && if "${CTL}" status >/dev/null 2>&1; then if "${CTL}" reload >/dev/null 2>&1; then echo "__RELOADED__"; else echo "__SAVED_ONLY__"; fi; else echo "__SAVED_ONLY__"; fi`;
    const res = await execKsu(cmd);
    btn.disabled = false;

    if (res.errno === 0) {
      configDirty = false;
      configLoadedFromDevice = true;
      const reloaded = res.stdout.includes("__RELOADED__");
      showToast(reloaded ? "配置已保存并热加载" : "配置已保存，启动服务后生效");
      await fetchStatus(reloaded);
    } else {
      showToast(`保存失败 (${res.stderr || res.errno})`);
    }
  }

  function setupTabs() {
    document.querySelectorAll(".tab").forEach((tab) => {
      tab.addEventListener("click", () => {
        const name = tab.dataset.tab;
        document.querySelectorAll(".tab").forEach((t) => {
          t.classList.toggle("active", t === tab);
          t.setAttribute("aria-selected", t === tab ? "true" : "false");
        });
        document.querySelectorAll(".tab-panel").forEach((p) => {
          p.classList.toggle("active", p.id === `tab-${name}`);
        });
        if (name === "logs") fetchLogs();
        if (name === "config" && !configDirty && !configLoadedFromDevice) loadConfigDirectly(true);
      });
    });
  }

  function startPolling() {
    clearInterval(pollTimer);
    pollTimer = setInterval(() => {
      if (!document.hidden && $("tab-overview").classList.contains("active")) {
        fetchStatus(false);
      }
    }, 5000);
  }

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && $("tab-overview").classList.contains("active")) {
      fetchStatus(false);
    }
  });

  document.addEventListener("click", (e) => {
    const copyEl = e.target.closest("[data-copy]");
    if (copyEl && copyEl.dataset.copy) {
      copyText(copyEl.dataset.copy, "");
    }
  });

  window.addEventListener("DOMContentLoaded", () => {
    if (!hasKsu) {
      $("demo-banner").classList.remove("hidden");
    }

    setupTabs();

    $("btn-refresh").addEventListener("click", async () => {
      await fetchStatus(true);
      showToast("状态已刷新");
    });

    $("btn-renew").addEventListener("click", async () => {
      if (!hasKsu) {
        showToast("预览模式：已发送续租信号");
        return;
      }
      await execKsu(`"${CTL}" renew`);
      showToast("已触发立即续租 / 探测");
      setTimeout(() => fetchStatus(true), 350);
    });

    $("btn-toggle").addEventListener("click", async () => {
      const mode = $("btn-toggle").dataset.mode === "start" ? "start" : "restart";
      if (!hasKsu) {
        showToast(`预览模式：${mode}`);
        return;
      }
      await execKsu(`"${CTL}" ${mode}`);
      showToast(mode === "start" ? "服务已启动" : "服务已重启");
      setTimeout(() => fetchStatus(true), 500);
    });

    $("cfg-iface-mode").addEventListener("change", () => {
      configDirty = true;
      updateCustomIfacesVisibility();
    });
    $("config-form").addEventListener("input", () => { configDirty = true; });
    $("config-form").addEventListener("change", () => { configDirty = true; });
    $("config-form").addEventListener("submit", saveConfig);
    $("btn-reload-cfg").addEventListener("click", () => loadConfigDirectly(false));

    $("btn-refresh-logs").addEventListener("click", fetchLogs);
    $("btn-copy-logs").addEventListener("click", () => {
      copyText($("log-box").textContent, "日志");
    });

    fetchStatus(true);
    setInterval(tickLeaseCountdowns, 1000);
    startPolling();
  });
})();
