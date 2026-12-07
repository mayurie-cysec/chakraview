/* ==========================================================================
   Dashboard client.

   Posts a scan config, then consumes a server-sent-event stream of progress
   and renders it. The scan itself lives on the server: this page can be
   reloaded, navigated away from or closed, and on return it reattaches to
   whatever is still running and is replayed the events it missed from the
   last sequence number it saw. Every value from the server reaches the DOM through
   textContent and nodes built by hand, never through innerHTML: scan output
   is attacker-influenced (page titles, service banners, hostnames supplied by
   third-party sources) and must not be able to inject markup into this page.
   ========================================================================== */

(function () {
  "use strict";

  var SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
  var PASSIVE_SET = ["github", "infra", "dns", "archive", "dorks"];
  var FAST_SET = ["infra", "dns", "subs", "http", "takeover"];

  var chakras = [];
  var tools = [];
  var state = { id: null, source: null, running: false, summary: null,
              filter: "all", lastSeq: 0, resumed: false };

  var $ = function (id) { return document.getElementById(id); };

  function show(node, visible) { node.hidden = !visible; }

  function message(text, kind) {
    var box = $("msg");
    box.textContent = "";
    if (!text) { box.classList.remove("on"); return; }
    var strong = document.createElement("strong");
    strong.textContent = kind === "error" ? "Could not start. " : "Note. ";
    box.appendChild(strong);
    box.appendChild(document.createTextNode(text));
    box.classList.add("on");
    box.classList.toggle("danger", kind === "error");
  }

  /* ── Setup ──────────────────────────────────────────────────────────── */

  function loadChakras() {
    return CV.api("/api/chakras")
      .then(function (data) {
        chakras = data.chakras || [];
        tools = data.tools || [];
        renderPicks();
        renderTools();
        renderRunList();
      })
      .catch(function () {
        message("Could not reach the ChakraView server. Is it still running?", "error");
      });
  }

  function renderPicks() {
    var host = $("chakra-picks");
    host.textContent = "";
    chakras.forEach(function (chakra) {
      var label = document.createElement("label");
      label.className = "check";
      var box = document.createElement("input");
      box.type = "checkbox";
      box.name = "chakra";
      box.value = chakra.key;
      box.checked = true;
      label.appendChild(box);
      label.appendChild(document.createTextNode(
        chakra.name.charAt(0) + chakra.name.slice(1).toLowerCase()
      ));
      var tag = document.createElement("em");
      tag.className = "k";
      tag.textContent = chakra.key;
      label.appendChild(tag);
      label.title = chakra.sub;
      host.appendChild(label);
    });
  }

  /* One checkbox per external tool. A tool that is not installed on the
     server is listed, so the operator knows it exists, but cannot be ticked. */
  function renderTools() {
    var host = $("tool-picks");
    host.textContent = "";
    tools.forEach(function (tool) {
      var label = document.createElement("label");
      label.className = "check" + (tool.installed ? "" : " off");
      var box = document.createElement("input");
      box.type = "checkbox";
      box.name = "tool";
      box.value = tool.key;
      box.disabled = !tool.installed;
      box.dataset.active = tool.active ? "1" : "";
      label.appendChild(box);

      var text = document.createElement("span");
      var name = document.createElement("span");
      name.className = "tname";
      name.textContent = tool.name;
      var cat = document.createElement("span");
      cat.className = "tcat";
      cat.textContent = tool.category + (tool.active ? "" : " · passive");
      var sum = document.createElement("span");
      sum.className = "tsum";
      sum.textContent = tool.installed
        ? tool.summary + ". Runs with " + titleCase(tool.chakra) + "."
        : "Not installed on this server — " + tool.install;
      text.appendChild(name);
      text.appendChild(cat);
      text.appendChild(sum);
      label.appendChild(text);
      host.appendChild(label);
    });
    if (!tools.length) {
      var none = document.createElement("p");
      none.className = "hint";
      none.textContent = "No tool integrations are available.";
      host.appendChild(none);
    }
    syncPassive();
  }

  function titleCase(word) {
    word = String(word || "");
    return word.charAt(0) + word.slice(1).toLowerCase();
  }

  function pickedTools() {
    var boxes = document.querySelectorAll('input[name="tool"]');
    var keys = [];
    for (var i = 0; i < boxes.length; i++) {
      if (boxes[i].checked && !boxes[i].disabled) keys.push(boxes[i].value);
    }
    return keys;
  }

  /* Passive mode sends nothing to the target, so the active chakras and the
     active tools are switched off rather than silently dropped by the server. */
  function syncPassive() {
    var passive = $("passive").checked;
    var active = ["subs", "http", "takeover", "ports", "js"];
    var boxes = document.querySelectorAll('input[name="chakra"]');
    for (var i = 0; i < boxes.length; i++) {
      if (active.indexOf(boxes[i].value) !== -1) {
        boxes[i].disabled = passive;
        boxes[i].parentElement.style.opacity = passive ? ".45" : "1";
      }
    }
    var toolBoxes = document.querySelectorAll('input[name="tool"]');
    for (var j = 0; j < toolBoxes.length; j++) {
      var installed = !toolBoxes[j].parentElement.classList.contains("off");
      if (installed && toolBoxes[j].dataset.active) {
        toolBoxes[j].disabled = passive;
        if (passive) toolBoxes[j].checked = false;
        toolBoxes[j].parentElement.style.opacity = passive ? ".45" : "1";
      }
    }
  }

  var PORT_HINTS = {
    top10: "The ten services most often exposed.",
    top25: "A quick sweep of the common services.",
    top100: "The hundred ports that matter on an external assessment.",
    top1000: "The 1000 most frequently open ports. Scans up to 20 hosts.",
    all: "Every port, 1 to 65535. Thorough and slow: limited to 3 hosts " +
         "(10 with Deep), the target itself first.",
    custom: "Your own ports and ranges."
  };

  function syncPorts() {
    var profile = $("ports").value;
    show($("custom-ports-field"), profile === "custom");
    var hint = PORT_HINTS[profile] || "";
    var protocol = $("protocol").value;
    if (protocol !== "tcp") {
      hint += " UDP ports are reported open only when the service answers" +
        (profile === "all" ? "; the UDP sweep covers the top 1000 unless nmap is selected." : ".");
    }
    $("ports-hint").textContent = hint;
  }

  function renderRunList() {
    var list = $("runlist");
    list.textContent = "";
    chakras.forEach(function (chakra) {
      var row = document.createElement("li");
      row.className = "runrow";
      row.id = "row-" + chakra.key;
      row.dataset.state = "idle";

      var dot = document.createElement("span");
      dot.className = "dot";

      var who = document.createElement("span");
      who.className = "who";
      who.textContent = chakra.num + ". " + chakra.name;
      var tag = document.createElement("em");
      tag.textContent = chakra.key;
      who.appendChild(tag);

      var pct = document.createElement("span");
      pct.className = "pct";
      pct.textContent = "—";

      var task = document.createElement("span");
      task.className = "task";
      task.textContent = "waiting";

      var meter = document.createElement("span");
      meter.className = "meter";
      var fill = document.createElement("i");
      fill.style.width = "0%";
      meter.appendChild(fill);

      row.appendChild(dot);
      row.appendChild(who);
      row.appendChild(pct);
      row.appendChild(task);
      row.appendChild(meter);
      list.appendChild(row);
    });
  }

  function picked() {
    var boxes = document.querySelectorAll('input[name="chakra"]');
    var keys = [];
    for (var i = 0; i < boxes.length; i++) {
      if (boxes[i].checked) keys.push(boxes[i].value);
    }
    return keys;
  }

  function setPicks(keys) {
    var boxes = document.querySelectorAll('input[name="chakra"]');
    for (var i = 0; i < boxes.length; i++) {
      boxes[i].checked = keys.indexOf(boxes[i].value) !== -1;
    }
  }

  function formats() {
    var boxes = document.querySelectorAll('input[name="fmt"]');
    var out = [];
    for (var i = 0; i < boxes.length; i++) {
      if (boxes[i].checked) out.push(boxes[i].value);
    }
    return out;
  }

  /* ── Feed ───────────────────────────────────────────────────────────── */

  var feedCount = 0;

  function feed(source, text, kind) {
    var list = $("feed");
    if (feedCount === 0) list.textContent = "";
    feedCount++;

    var item = document.createElement("li");
    if (kind) item.className = kind;
    var src = document.createElement("span");
    src.className = "src";
    src.textContent = source;
    var msg = document.createElement("span");
    msg.className = "msg";
    msg.textContent = text;
    item.appendChild(src);
    item.appendChild(msg);
    list.appendChild(item);

    /* Keep the DOM bounded — a deep scan emits thousands of lines. */
    while (list.children.length > 300) list.removeChild(list.firstChild);
    list.scrollTop = list.scrollHeight;
  }

  /* ── Event handling ─────────────────────────────────────────────────── */

  function row(key) { return $("row-" + key); }

  function handle(payload) {
    var key = payload.key;

    switch (payload.event) {
      case "start":
        $("run-title").textContent = "Formation running against " + payload.target;
        (payload.chakras || []).forEach(function (k) {
          var r = row(k);
          if (r) r.dataset.state = "queued";
        });
        break;

      case "chakra_start":
        if (row(key)) {
          row(key).dataset.state = "running";
          row(key).querySelector(".task").textContent = "starting";
        }
        break;

      case "task":
        if (row(key)) {
          row(key).querySelector(".task").textContent = payload.label;
          row(key).querySelector(".pct").textContent = payload.total
            ? "0 / " + payload.total : "…";
          row(key).querySelector(".meter i").style.width = "0%";
        }
        break;

      case "advance":
        if (row(key) && payload.total) {
          var ratio = Math.min(100, (payload.done / payload.total) * 100);
          row(key).querySelector(".meter i").style.width = ratio.toFixed(1) + "%";
          row(key).querySelector(".pct").textContent =
            payload.done + " / " + payload.total;
        }
        break;

      case "hit":
        feed(key, payload.text);
        break;

      case "note":
        feed(key, payload.text, "note");
        break;

      case "finding":
        feed((payload.chakra || "").toLowerCase(),
             payload.severity + " · " + payload.title, "find");
        break;

      case "chakra_done":
        /* The module's own summary — the line worth keeping on screen. */
        if (row(key) && row(key).dataset.state !== "skipped" && payload.summary) {
          row(key).querySelector(".task").textContent = payload.summary;
        }
        break;

      case "chakra_elapsed":
        /* The engine's timing. Completes the row without replacing the
           summary the module already reported. */
        if (row(key) && row(key).dataset.state !== "skipped") {
          row(key).dataset.state = "done";
          row(key).querySelector(".meter i").style.width = "100%";
          row(key).querySelector(".pct").textContent = payload.seconds + "s";
        }
        break;

      case "chakra_skip":
        if (row(key)) {
          row(key).dataset.state = "skipped";
          row(key).querySelector(".task").textContent = "skipped — " + payload.reason;
          row(key).querySelector(".pct").textContent = "—";
        }
        break;

      case "done":
        state.summary = payload.summary;
        renderResults(payload.summary, payload.reports || {});
        finish(payload.state === "cancelled"
          ? "Scan stopped. Partial results below."
          : null);
        break;

      case "error":
        message(payload.message, "error");
        finish(null);
        break;

      case "close":
        finish(null);
        break;
    }
  }

  /* ── Results ────────────────────────────────────────────────────────── */

  function tile(key, value) {
    var box = document.createElement("div");
    box.className = "tile";
    var k = document.createElement("div");
    k.className = "k";
    k.textContent = key;
    var v = document.createElement("div");
    v.className = "v";
    v.textContent = value;
    box.appendChild(k);
    box.appendChild(v);
    return box;
  }

  function renderResults(summary, reports) {
    show($("pane-results"), true);

    var riskClass = {
      CRITICAL: "critical", HIGH: "high", MEDIUM: "medium",
      LOW: "low", CLEAN: "info"
    }[summary.risk_label] || "info";

    $("risk-label").textContent = summary.risk_label;
    $("risk-label").style.color = "var(--sev-" + riskClass + ")";
    $("risk-score").textContent = summary.risk_score + " / 100";
    $("risk-time").textContent = summary.duration + "s";
    $("risk-meter").style.width = summary.risk_score + "%";

    var sevline = $("sevline");
    sevline.textContent = "";
    SEVERITIES.forEach(function (name) {
      var count = (summary.severity_counts || {})[name] || 0;
      if (!count) return;
      var badge = document.createElement("span");
      badge.className = "sev " + name.toLowerCase();
      badge.textContent = count + " " + name;
      sevline.appendChild(badge);
    });

    var tiles = $("tiles");
    tiles.textContent = "";
    var counts = summary.counts || {};
    tiles.appendChild(tile("Findings", counts.findings || 0));
    tiles.appendChild(tile("Subdomains", counts.subdomains || 0));
    tiles.appendChild(tile("Resolving", counts.resolved || 0));
    tiles.appendChild(tile("Live hosts", counts.alive || 0));
    tiles.appendChild(tile("Open ports", counts.open_ports || 0));
    tiles.appendChild(tile("Takeover", counts.takeover || 0));
    tiles.appendChild(tile("JS secrets", counts.secrets || 0));
    tiles.appendChild(tile("Endpoints", counts.endpoints || 0));

    renderFilters(summary);
    renderFindings(summary.findings || []);
    renderHosts(summary.hosts || []);
    renderPorts(summary.ports || []);
    renderTakeover(summary.takeover || []);
    renderRunDetail(summary);
    renderDownloads(reports);
  }

  function renderFilters(summary) {
    var host = $("sev-filters");
    host.textContent = "";
    var counts = summary.severity_counts || {};

    function button(level, label) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.dataset.level = level;
      btn.textContent = label;
      btn.setAttribute("aria-pressed", String(state.filter === level));
      btn.addEventListener("click", function () {
        state.filter = level;
        renderFindings(summary.findings || []);
        renderFilters(summary);
      });
      return btn;
    }

    host.appendChild(button("all", "All (" + (summary.findings || []).length + ")"));
    SEVERITIES.forEach(function (name) {
      if (counts[name]) {
        host.appendChild(button(
          name.toLowerCase(),
          name.charAt(0) + name.slice(1).toLowerCase() + " (" + counts[name] + ")"
        ));
      }
    });
  }

  function renderFindings(findings) {
    var host = $("findings");
    host.textContent = "";

    var shown = findings.filter(function (f) {
      return state.filter === "all" ||
        String(f.severity).toLowerCase() === state.filter;
    });

    if (!shown.length) {
      var none = document.createElement("p");
      none.style.color = "var(--faint)";
      none.textContent = findings.length
        ? "No findings at this severity."
        : "No findings recorded.";
      host.appendChild(none);
      return;
    }

    shown.forEach(function (f) { host.appendChild(findingCard(f)); });
  }

  function el(tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  }

  /* A reproduction step is a plain string. When it carries a command, set
     the command apart so it can be read and copied on its own. */
  var COMMAND = new RegExp(
    "^(?:([^:]{3,90}):\\s+)?((?:curl|dig|nmap|nc|openssl|sslscan|nuclei|nikto|ffuf|" +
    "whatweb|wafw00f|theHarvester|python3|export|for|redis-cli|snmpwalk|ntpq|" +
    "nmblookup|rpcinfo|smbclient|showmount|rsync|telnet|pg_isready|printf|grep)\\s[\\s\\S]+)$");

  function stepNode(step) {
    var li = document.createElement("li");
    var match = COMMAND.exec(String(step).trim());
    if (!match) { li.textContent = step; return li; }
    var parts = match[2].split("  — ");
    if (match[1]) li.appendChild(document.createTextNode(match[1] + ":"));
    li.appendChild(el("span", "cmd", parts[0].trim()));
    if (parts.length > 1) li.appendChild(el("span", "note", parts.slice(1).join(" — ").trim()));
    return li;
  }

  function findingCard(f) {
    var level = String(f.severity).toLowerCase();
    var card = el("article", "find " + level);

    var head = el("div", "find-head");
    if (f.id) head.appendChild(el("span", "fid", f.id));
    head.appendChild(el("span", "sev " + level, f.severity));
    head.appendChild(el("h3", null, f.title));
    card.appendChild(head);

    var where = el("dl", "find-where");
    function fact(term, value, plain) {
      if (!value) return;
      var box = document.createElement("div");
      box.appendChild(el("dt", null, term));
      box.appendChild(el("dd", plain ? "plain" : null, value));
      where.appendChild(box);
    }
    fact("Location", f.location || f.asset);
    fact("Asset", f.asset, true);
    fact("Found by", f.tool ? f.tool + " (via " + titleCase(f.chakra) + ")"
                            : titleCase(f.chakra), true);
    card.appendChild(where);

    var body = el("div", "find-body");
    function block(title, text, cls) {
      if (!text) return;
      body.appendChild(el("h4", null, title));
      body.appendChild(el(cls ? "div" : "p", cls || null, text));
    }
    block("Description", f.detail);
    block("Impact", f.impact);
    block("Evidence", f.evidence, "ev");

    var affected = f.affected || [];
    if (affected.length) {
      body.appendChild(el("h4", null, "Affected (" + affected.length + ")"));
      var list = el("ul", "find-items");
      var LIMIT = 8;
      affected.forEach(function (item, index) {
        var li = el("li", null, item);
        if (index >= LIMIT) li.hidden = true;
        list.appendChild(li);
      });
      body.appendChild(list);
      if (affected.length > LIMIT) {
        var more = el("button", "find-more", "Show " + (affected.length - LIMIT) + " more");
        more.type = "button";
        more.addEventListener("click", function () {
          for (var i = 0; i < list.children.length; i++) list.children[i].hidden = false;
          more.remove();
        });
        body.appendChild(more);
      }
    }

    var steps = f.steps || [];
    if (steps.length) {
      body.appendChild(el("h4", null, "Steps to reproduce"));
      var ol = el("ol", "find-steps");
      steps.forEach(function (step) { ol.appendChild(stepNode(step)); });
      body.appendChild(ol);
    }

    block("Remediation", f.remediation, "fix");

    var refs = (f.references || []).filter(function (ref) {
      return /^https?:\/\//.test(ref);
    }).slice(0, 5);
    if (refs.length) {
      body.appendChild(el("h4", null, "References"));
      var para = document.createElement("p");
      refs.forEach(function (ref, index) {
        if (index) para.appendChild(document.createTextNode(" · "));
        var link = document.createElement("a");
        link.href = ref;
        link.target = "_blank";
        link.rel = "noopener noreferrer nofollow";
        link.textContent = ref.replace(/^https?:\/\//, "").slice(0, 70);
        para.appendChild(link);
      });
      body.appendChild(para);
    }

    card.appendChild(body);
    return card;
  }

  function table(headers, rows) {
    var wrap = document.createElement("table");
    var thead = document.createElement("thead");
    var hrow = document.createElement("tr");
    headers.forEach(function (name) {
      var th = document.createElement("th");
      th.scope = "col";
      th.textContent = name;
      hrow.appendChild(th);
    });
    thead.appendChild(hrow);
    wrap.appendChild(thead);

    var tbody = document.createElement("tbody");
    rows.forEach(function (cells) {
      var tr = document.createElement("tr");
      cells.forEach(function (cell) {
        var td = document.createElement("td");
        if (cell && cell.nodeType) td.appendChild(cell);
        else td.textContent = cell === null || cell === undefined ? "—" : String(cell);
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    wrap.appendChild(tbody);
    return wrap;
  }

  function statusBadge(status) {
    var badge = document.createElement("span");
    if (status === null || status === undefined) {
      badge.className = "sev info";
      badge.textContent = "—";
      return badge;
    }
    var level = "info";
    if (status >= 200 && status < 300) level = "low";
    else if (status === 401 || status === 403) level = "medium";
    else if (status >= 500) level = "high";
    badge.className = "sev " + level;
    badge.textContent = String(status);
    return badge;
  }

  function renderHosts(hosts) {
    var host = $("hosts");
    host.textContent = "";
    if (!hosts.length) {
      host.innerHTML = '<p style="color:var(--faint);padding:16px">' +
        "No subdomains collected.</p>";
      return;
    }
    host.appendChild(table(
      ["Status", "Host", "Address", "Title", "Technology", "Ports", "Sources"],
      hosts.map(function (h) {
        var name;
        if (h.url) {
          name = document.createElement("a");
          name.href = h.url;
          name.target = "_blank";
          name.rel = "noopener noreferrer nofollow";
          name.textContent = h.host;
        } else {
          name = document.createElement("code");
          name.textContent = h.host;
        }
        return [
          statusBadge(h.status),
          name,
          (h.ips || []).join(", ") || "—",
          h.title || "—",
          (h.tech || []).join(", ") || "—",
          (h.ports || []).concat((h.udp_ports || []).map(function (p) {
            return p + "/udp";
          })).join(", ") || "—",
          (h.sources || []).join(", ")
        ];
      })
    ));
  }

  function renderPorts(rows) {
    var host = $("ports-table");
    host.textContent = "";
    if (!rows.length) {
      var none = el("p", null, "No open ports recorded.");
      none.style.cssText = "color:var(--faint);padding:16px";
      host.appendChild(none);
      return;
    }
    host.appendChild(table(
      ["Host", "Port", "Service", "Version / banner"],
      rows.map(function (r) {
        return [r.host, r.port + "/" + r.proto, r.service || "—", r.detail || "—"];
      })
    ));
  }

  function renderTakeover(hits) {
    var host = $("takeover");
    host.textContent = "";
    if (!hits.length) {
      var ok = document.createElement("p");
      ok.style.color = "var(--ok)";
      ok.textContent = "No dangling CNAMEs found.";
      host.appendChild(ok);
      return;
    }
    var wrap = document.createElement("div");
    wrap.className = "scroll";
    wrap.appendChild(table(
      ["Host", "CNAME", "Service", "Confidence", "Signal"],
      hits.map(function (h) {
        var badge = document.createElement("span");
        badge.className = "sev " + (h.confidence === "high" ? "high" : "medium");
        badge.textContent = h.confidence;
        return [h.host, h.cname, h.service, badge, h.signal];
      })
    ));
    host.appendChild(wrap);
  }

  function renderRunDetail(summary) {
    var host = $("rundetail");
    host.textContent = "";

    function block(title, items, style) {
      if (!items || !items.length) return;
      var head = document.createElement("h3");
      head.style.cssText = "font-size:12px;letter-spacing:.12em;" +
        "text-transform:uppercase;color:" + (style || "var(--saffron)") +
        ";margin:18px 0 9px";
      head.textContent = title;
      host.appendChild(head);
      var list = document.createElement("ul");
      list.className = "pills";
      items.forEach(function (item) {
        var li = document.createElement("li");
        li.textContent = item;
        list.appendChild(li);
      });
      host.appendChild(list);
    }

    var techs = Object.keys(summary.technologies || {}).map(function (name) {
      return name + " ×" + summary.technologies[name];
    });
    var ran = summary.tools || [];
    if (ran.length) {
      var head = document.createElement("h3");
      head.style.cssText = "font-size:12px;letter-spacing:.12em;" +
        "text-transform:uppercase;color:var(--saffron);margin:18px 0 9px";
      head.textContent = "External tools";
      host.appendChild(head);
      var wrap = el("div", "scroll");
      wrap.appendChild(table(
        ["Tool", "Status", "Time", "Command", "Result"],
        ran.map(function (t) {
          var cmd = el("code", null, t.command || "—");
          return [t.name, t.status, (t.seconds || 0) + "s", cmd, t.summary || "—"];
        })
      ));
      host.appendChild(wrap);
    }
    block("Technologies identified", techs);
    block("Skipped chakras", summary.skipped || []);
    block("Errors", summary.errors || [], "var(--sev-high)");

    if (!host.childNodes.length) {
      var none = document.createElement("p");
      none.style.color = "var(--faint)";
      none.textContent = "Nothing skipped, nothing failed.";
      host.appendChild(none);
    }
  }

  function renderDownloads(reports) {
    var host = $("downloads");
    host.textContent = "";
    var names = Object.keys(reports || {});
    if (!names.length) return;

    var label = document.createElement("span");
    label.style.cssText = "font-size:12px;color:var(--faint);align-self:center";
    label.textContent = "Reports written:";
    host.appendChild(label);

    names.forEach(function (fmt) {
      var link = document.createElement("a");
      link.className = "btn btn-ghost btn-sm";
      link.href = "/api/report/" + encodeURIComponent(reports[fmt]);
      link.textContent = fmt === "xlsx" ? "Excel" : fmt.toUpperCase();
      link.setAttribute("download", reports[fmt]);
      host.appendChild(link);
    });
  }

  /* ── Lifecycle ──────────────────────────────────────────────────────── */

  /* Open the event stream for a scan, asking to be replayed everything after
     the last sequence we rendered. Used both to follow a scan we just
     started and to pick one up again after a reload. */
  function attach(scanId, afterSeq) {
    state.id = scanId;
    state.lastSeq = afterSeq || 0;
    state.running = true;
    $("btn-start").disabled = true;
    $("btn-start").textContent = "Running…";
    show($("btn-stop"), true);

    if (state.source) { state.source.close(); }
    state.source = new EventSource(
      "/api/events/" + encodeURIComponent(scanId) + "?after=" + state.lastSeq);

    state.source.onmessage = function (e) {
      try {
        var payload = JSON.parse(e.data);
        if (payload.seq) state.lastSeq = Math.max(state.lastSeq, payload.seq);
        handle(payload);
      } catch (err) { /* a malformed frame is not worth tearing down for */ }
    };
    state.source.onerror = function () {
      /* EventSource reconnects by itself and replays via Last-Event-ID. Only
         treat it as fatal once the scan is no longer running. */
      if (!state.running) { finish(null); }
    };
  }

  /* On load: follow ?scan=<id> if present, otherwise pick up whatever this
     account still has running. */
  function resume() {
    var wanted = new URLSearchParams(location.search).get("scan");
    return CV.api("/api/history?status=active&limit=5").then(function (data) {
      var active = data.active || [];
      var target = wanted
        ? { id: wanted }
        : (active.length ? active[0] : null);
      if (!target) return false;

      return CV.api("/api/scan/" + encodeURIComponent(target.id))
        .then(function (detail) {
          var scan = detail.scan;
          renderRunList();
          show($("pane-idle"), false);
          show($("pane-run"), true);
          $("domain").value = scan.target;
          $("run-title").textContent =
            (scan.status === "running" ? "Formation running against "
                                       : "Scan of ") + scan.target;

          if (detail.summary) {
            state.summary = detail.summary;
            renderResults(detail.summary, detail.reports || {});
          }
          if (detail.live) {
            feedCount = 0;
            $("feed").innerHTML = '<li class="empty"><span class="msg">' +
              "catching up…</span></li>";
            attach(scan.id, 0);
            resumedNote("Reattached to the scan of " + scan.target +
              " that was already running. Nothing was lost while you were away.");
          } else {
            finish(null);
            if (wanted) {
              resumedNote("Showing the finished scan of " + scan.target + ".");
            }
          }
          return true;
        });
    }).catch(function () { return false; });
  }

  function resumedNote(text) {
    var box = $("resumed");
    if (!box) return;
    box.textContent = "";
    var strong = document.createElement("strong");
    strong.textContent = "Picked up where you left off. ";
    box.appendChild(strong);
    box.appendChild(document.createTextNode(text));
    box.classList.add("on");
  }

  function finish(note) {
    state.running = false;
    $("btn-start").disabled = false;
    $("btn-start").textContent = "Run scan again";
    show($("btn-stop"), false);
    if (state.source) { state.source.close(); state.source = null; }
    if (note) message(note, "note");
  }

  function start(event) {
    event.preventDefault();
    if (state.running) return;

    var domain = $("domain").value.trim();
    if (!domain) {
      message("Enter a target domain first.", "error");
      $("domain").focus();
      return;
    }
    var keys = picked();
    var toolKeys = pickedTools();
    if (!keys.length && !toolKeys.length) {
      message("Select at least one chakra or tool.", "error");
      return;
    }
    if ($("ports").value === "custom" && !$("custom-ports").value.trim()) {
      message("Enter the ports to scan, for example 22,80,8000-8100.", "error");
      $("custom-ports").focus();
      return;
    }

    message("", null);
    feedCount = 0;
    state.filter = "all";
    renderRunList();
    show($("pane-idle"), false);
    show($("pane-run"), true);
    show($("pane-results"), false);
    $("feed").innerHTML =
      '<li class="empty"><span class="msg">waiting for the first result…</span></li>';

    $("btn-start").disabled = true;
    $("btn-start").textContent = "Running…";
    show($("btn-stop"), true);
    state.running = true;

    CV.api("/api/scan", {
      method: "POST",
      body: {
        domain: domain,
        only: keys.length === chakras.length ? [] : keys,
        /* No chakra ticked means tools only: say so explicitly, because an
           empty "only" means every chakra. */
        skip: keys.length ? [] : chakras.map(function (c) { return c.key; }),
        passive_only: $("passive").checked,
        deep: $("deep").checked,
        ports: $("ports").value,
        custom_ports: $("custom-ports").value.trim(),
        protocol: $("protocol").value,
        tools: toolKeys,
        concurrency: parseInt($("concurrency").value, 10) || 50,
        formats: formats()
      }
    })
      .then(function (data) {
        $("run-title").textContent = "Formation running against " + data.target;
        attach(data.id, 0);
        history.replaceState({}, "", "?scan=" + encodeURIComponent(data.id));
      })
      .catch(function (err) {
        message(err.message || "Could not start the scan.", "error");
        finish(null);
      });
  }

  function stop() {
    if (!state.id) return;
    $("btn-stop").disabled = true;
    $("btn-stop").textContent = "Stopping…";
    CV.api("/api/scan/" + encodeURIComponent(state.id) + "/stop", { method: "POST" })
      .catch(function () { /* the done event arrives regardless */ })
      .then(function () {
        $("btn-stop").disabled = false;
        $("btn-stop").textContent = "Stop";
      });
  }

  function tabs() {
    var buttons = document.querySelectorAll('.tabs [role="tab"]');
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].addEventListener("click", function (e) {
        var target = e.currentTarget;
        for (var j = 0; j < buttons.length; j++) {
          var selected = buttons[j] === target;
          buttons[j].setAttribute("aria-selected", String(selected));
          $(buttons[j].getAttribute("aria-controls")).hidden = !selected;
        }
      });
    }
  }

  function pickButtons() {
    var buttons = document.querySelectorAll("[data-pick]");
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].addEventListener("click", function (e) {
        var mode = e.currentTarget.dataset.pick;
        if (mode === "all") {
          setPicks(chakras.map(function (c) { return c.key; }));
        } else if (mode === "none") {
          setPicks([]);
        } else if (mode === "passive") {
          setPicks(PASSIVE_SET);
          $("passive").checked = true;
        } else if (mode === "fast") {
          setPicks(FAST_SET);
          $("passive").checked = false;
        }
        syncPassive();
      });
    }
  }

  function init() {
    CV.load()
      .then(loadChakras)
      .then(resume)
      .catch(function () { /* redirected to the login page */ });
    $("scan-form").addEventListener("submit", start);
    $("btn-stop").addEventListener("click", stop);
    tabs();
    pickButtons();

    /* Passive mode and the active chakras and tools are mutually exclusive —
       reflect that in the UI instead of letting the server silently drop them. */
    $("passive").addEventListener("change", syncPassive);
    $("ports").addEventListener("change", syncPorts);
    $("protocol").addEventListener("change", syncPorts);
    syncPorts();

    var toolButtons = document.querySelectorAll("[data-tools]");
    for (var t = 0; t < toolButtons.length; t++) {
      toolButtons[t].addEventListener("click", function (e) {
        var on = e.currentTarget.dataset.tools === "all";
        var boxes = document.querySelectorAll('input[name="tool"]');
        for (var i = 0; i < boxes.length; i++) {
          boxes[i].checked = on && !boxes[i].disabled;
        }
      });
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
