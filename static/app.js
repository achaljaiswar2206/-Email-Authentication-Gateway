/* Client-side logic for Secure Email Authentication Gateway */

const SAMPLE_HEADERS = {
  pass: `From: "Security Team" <security@example.com>
To: user@example.org
Subject: Monthly Account Security Summary
Date: Tue, 01 Dec 2026 10:15:00 +0000
Return-Path: <bounce@example.com>
Authentication-Results: mx.example.org;
    spf=pass (sender IP is 203.0.113.10) smtp.mailfrom=example.com;
    dkim=pass header.i=@example.com header.s=default;
    dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=example.com
DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=default;
    h=from:to:subject:date; bh=samplehash==; b=samplesignature==`,

  fail: `From: "Bank Support" <support@trusted-bank.example>
To: customer@example.org
Subject: Urgent: Verify Your Account Immediately
Date: Tue, 01 Dec 2026 11:30:00 +0000
Return-Path: <mailer@unknown-relay.example>
Authentication-Results: mx.example.org;
    spf=fail (sender IP 198.51.100.44 not permitted) smtp.mailfrom=unknown-relay.example;
    dkim=fail (signature verification failed) header.d=trusted-bank.example;
    dmarc=fail (p=REJECT) header.from=trusted-bank.example`,

  none: `From: newsletter@small-blog.example
To: reader@example.org
Subject: Weekly Tech Digest
Date: Tue, 01 Dec 2026 09:00:00 +0000
Message-ID: <digest-42@small-blog.example>
Received-SPF: none (mx.example.org: small-blog.example does not designate permitted sender hosts)`
};

function setBadgeStyle(el, status) {
  el.textContent = status;
  el.className = "badge";
  const upper = (status || "").toUpperCase();
  if (upper === "PASS" || upper === "VALID") {
    el.classList.add("badge-pass");
  } else if (upper === "FAIL" || upper === "MISSING" || upper === "MISCONFIGURED" || upper === "ERROR") {
    el.classList.add("badge-fail");
  } else if (upper === "WARNING") {
    el.classList.add("badge-warn");
  } else {
    el.classList.add("badge-none");
  }
}

function renderListItems(listEl, items) {
  listEl.innerHTML = "";
  items.forEach((item) => {
    const li = document.createElement("li");
    li.textContent = item;
    listEl.appendChild(li);
  });
}

function formatMethodDetail(methodObj) {
  if (!methodObj || !methodObj.raw) {
    return "No result found in headers.";
  }
  return `Reported '${methodObj.raw}' in ${methodObj.source}`;
}

async function analyzeHeaders() {
  const input = document.getElementById("raw-headers-input");
  const errorBox = document.getElementById("analyze-error");
  const resultsPanel = document.getElementById("analyze-results");
  const loading = document.getElementById("analyze-loading");

  errorBox.classList.add("hidden");
  resultsPanel.classList.add("hidden");
  loading.classList.remove("hidden");

  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ raw_headers: input.value }),
    });

    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.detail || "Unable to analyze the provided headers.");
    }

    // Trust notice
    document.getElementById("trust-notice-text").textContent = data.trust_notice;

    // Summary box
    const summaryBox = document.getElementById("auth-summary-box");
    summaryBox.className = "summary-box";
    const overallBadge = document.getElementById("overall-badge");
    overallBadge.className = "summary-pill";

    if (data.summary.overall_status === "LIKELY_AUTHENTIC") {
      summaryBox.classList.add("status-authentic");
      overallBadge.classList.add("badge-pass");
      overallBadge.textContent = "PASS (HEADER CLAIMS)";
    } else if (data.summary.overall_status === "SUSPICIOUS") {
      summaryBox.classList.add("status-suspicious");
      overallBadge.classList.add("badge-fail");
      overallBadge.textContent = "SUSPICIOUS";
    } else {
      summaryBox.classList.add("status-unverified");
      overallBadge.classList.add("badge-warn");
      overallBadge.textContent = "UNVERIFIED";
    }

    document.getElementById("overall-verdict").textContent = data.summary.verdict_label;
    document.getElementById("overall-explanation").textContent = data.summary.explanation;

    // Individual protocol cards
    setBadgeStyle(document.getElementById("spf-badge"), data.authentication.spf.status);
    document.getElementById("spf-detail").textContent = formatMethodDetail(data.authentication.spf);

    setBadgeStyle(document.getElementById("dkim-badge"), data.authentication.dkim.status);
    document.getElementById("dkim-detail").textContent = formatMethodDetail(data.authentication.dkim);

    setBadgeStyle(document.getElementById("dmarc-badge"), data.authentication.dmarc.status);
    document.getElementById("dmarc-detail").textContent = formatMethodDetail(data.authentication.dmarc);

    // Metadata
    const meta = data.metadata;
    document.getElementById("meta-from").textContent = meta.from || "—";
    document.getElementById("meta-return-path").textContent = meta.return_path || "—";
    document.getElementById("meta-subject").textContent = meta.subject || "—";
    document.getElementById("meta-date").textContent = meta.date || "—";

    if (meta.dkim_signature && meta.dkim_signature.present) {
      const d = meta.dkim_signature.domain || "unknown";
      const s = meta.dkim_signature.selector || "unknown";
      document.getElementById("meta-dkim-sig").textContent = `Present (d=${d}, s=${s})`;
    } else {
      document.getElementById("meta-dkim-sig").textContent = "Not present";
    }

    renderListItems(document.getElementById("header-recommendations"), data.summary.recommendations);
    resultsPanel.classList.remove("hidden");
  } catch (err) {
    errorBox.textContent = err.message || "An unexpected error occurred.";
    errorBox.classList.remove("hidden");
  } finally {
    loading.classList.add("hidden");
  }
}

async function checkDns(event) {
  event.preventDefault();
  const domain = document.getElementById("domain-input").value;
  const selector = document.getElementById("selector-input").value;
  const errorBox = document.getElementById("dns-error");
  const resultsPanel = document.getElementById("dns-results");
  const loading = document.getElementById("dns-loading");

  errorBox.classList.add("hidden");
  resultsPanel.classList.add("hidden");
  loading.classList.remove("hidden");

  try {
    const response = await fetch("/api/dns-check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        domain: domain,
        dkim_selector: selector.trim() ? selector.trim() : null,
      }),
    });

    const data = await response.json();
    if (!response.ok) {
      throw new Error(data.detail || "Unable to check DNS records.");
    }

    document.getElementById("dns-checked-domain").textContent = data.domain;

    const tbody = document.getElementById("dns-results-body");
    tbody.innerHTML = "";

    const rows = [
      { name: "SPF", item: data.spf },
      { name: "DMARC", item: data.dmarc },
      {
        name: data.dkim.selector ? `DKIM (${data.dkim.selector})` : "DKIM",
        item: data.dkim,
      },
    ];

    rows.forEach(({ name, item }) => {
      const tr = document.createElement("tr");

      const tdName = document.createElement("td");
      const strong = document.createElement("strong");
      strong.textContent = name;
      tdName.appendChild(strong);

      const tdStatus = document.createElement("td");
      const badge = document.createElement("span");
      setBadgeStyle(badge, item.status);
      tdStatus.appendChild(badge);

      const tdDetails = document.createElement("td");
      tdDetails.textContent = item.details;

      const tdRecord = document.createElement("td");
      if (item.record) {
        const code = document.createElement("code");
        code.className = "code-wrap";
        code.textContent = item.record;
        tdRecord.appendChild(code);
      } else {
        tdRecord.textContent = "—";
      }

      tr.appendChild(tdName);
      tr.appendChild(tdStatus);
      tr.appendChild(tdDetails);
      tr.appendChild(tdRecord);
      tbody.appendChild(tr);
    });

    renderListItems(document.getElementById("dns-recommendations"), data.recommendations);
    resultsPanel.classList.remove("hidden");
  } catch (err) {
    errorBox.textContent = err.message || "An unexpected error occurred during DNS lookup.";
    errorBox.classList.remove("hidden");
  } finally {
    loading.classList.add("hidden");
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const textarea = document.getElementById("raw-headers-input");

  document.getElementById("btn-sample-pass").addEventListener("click", () => {
    textarea.value = SAMPLE_HEADERS.pass;
  });
  document.getElementById("btn-sample-fail").addEventListener("click", () => {
    textarea.value = SAMPLE_HEADERS.fail;
  });
  document.getElementById("btn-sample-none").addEventListener("click", () => {
    textarea.value = SAMPLE_HEADERS.none;
  });
  document.getElementById("btn-clear-headers").addEventListener("click", () => {
    textarea.value = "";
    document.getElementById("analyze-results").classList.add("hidden");
    document.getElementById("analyze-error").classList.add("hidden");
  });

  document.getElementById("btn-analyze").addEventListener("click", analyzeHeaders);
  document.getElementById("dns-form").addEventListener("submit", checkDns);

  document.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-target");
      const text = document.getElementById(targetId).textContent;
      try {
        await navigator.clipboard.writeText(text);
        const original = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(() => {
          btn.textContent = original;
        }, 1500);
      } catch {
        btn.textContent = "Copy failed";
      }
    });
  });
});
