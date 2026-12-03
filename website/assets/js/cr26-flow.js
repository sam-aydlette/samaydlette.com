/* The CR26 flow figure, from the operator's no-cap workshop (drafts/cr26-flow.html), adapted for the Trust Center:
   scoped to .cr26fig, mapped onto the site's colour tokens, no stored preferences and no URL hash. */
(() => {
  const STEPS = [["Inputs", "Every report begins as one of these seven streams. Some are your own facts; others you borrow, so note which version you read."], ["Evaluate & key", "This is where the story gets its joins. An ID you don't stamp here can't be recovered later."], ["Reports on their clocks", "Eight reports, several clocks, and one field in common."], ["The export", "Everything is on time, yet the ages run from current to 63 days."], ["Trust center", "Every version lives in one place, so a reader never needs you to assemble anything."], ["All necessary parties", "The authorizing official reads in this order. Your package should answer in the same order."], ["Feedback", "The loop is what turns a submission into a relationship."], ["CSP", "You write the story. Everything still lit is yours."], ["Independent assessor", "You verify the story: that the mechanism works, not every record it produces. You report what you found, and FedRAMP decides whether the service earns and maintains Certification."], ["Authorizing official & agency", "You judge the story, using only what's already published."], ["A KEV drops", "Now test it. One agency, one question, one morning: are we affected?"], ["KEV published", "The clock starts outside your system, and mitigation doesn't stop it."], ["The agency asks", "The question starts from the agency's list, not yours."], ["Offering", "This is the one join you get for free. You build everything below it."], ["Feature", "The agency knows what it bought, not how you built it."], ["Services", "CR26 requires this hop but gives it nowhere to live."], ["Component", "This hop decides the answer, and only your own ID gets through it."], ["Owner", "A finding without an owner has a clock and no one to stop it."], ["Finding", "The rating is what makes this urgent: at Class C, it should be handled as an incident from the moment you rate it."], ["The answer", "The way back up is shorter than the way down. Once the joins exist, the reader needs one view."], ["Where it breaks", "Five places the story stops. For each one, which record would have carried it through?"]], NOTES = [[["", "Yours: configuration, scanner output, alerts, change requests and your officials' decisions.", ""], ["", "Borrowed: CISA's KEV catalog, EPSS and upstream offerings. They change without telling you.", ""], ["", "People find things too. Pen test and assessor findings join the same stream as everything else.", "VDR-CSO-DET"], ["", "Customer configuration isn't here. In my view, the provider should be blind to it.", ""]], [["", "Every finding lands on a component: a Package URL for software, the cloud's resource ID for infrastructure.", ""], ["", "IRV: internet-reachable. LEV: likely exploitable. PAIN: potential agency impact, rated N0 to N5.", "VER-EVA-EIR, VER-EVA-ELX, VER-EVA-EPA"], ["", "Two clocks run here. Evaluate within 5 days of detection, then mitigate within the PAIN timeframe, counted from that evaluation.", "VER-TFR-EVU, VDR-TFR-PVR"], ["", "The schemas have no field for a component on a finding. The blue labels are joins you have to build.", ""]], [["", "CPO: the certification package overview. SDR: the security decision record. Together, what the offering is and how it meets the rules.", ""], ["", "VDT, History, AVI: vulnerability detail, past activity, and accepted vulnerabilities. POA&Ms are gone.", "VER-RPT-VDT, VER-TFR-MRH, VER-RPT-AVI"], ["", "IIR, OIR, FIR: initial, ongoing and final incident reports. SCN: significant change notification. OCR: ongoing certification report.", ""], ["", "Rev5 runs the same VDR, incident and OCR clocks. The big difference: a Class C package only has to be complete once a year, not every 2 weeks.", "CPO-CSF-CPM, CPO-CSX-CPM"]], [["", "This is how good work can look incoherent: a reader opens the CPO and the OCR side by side and sees two different moments.", ""], ["", "CR26's official snapshots line up with each OCR. Any other export mixes moments.", "CDS-CSO-HAD"], ["", "A signature and a timestamp on every version let the reader line them up.", ""]], [["", "CR26 calls it the complete and definitive source. Keep it append-only and signed, because readers have no other copy to check it against.", "FRD-TRC"], ["", "The views are reads of one history, not separate documents. The OCR is drawn from it too.", ""], ["", "Agencies must be able to ingest OSCAL and JSON, so expect your data in their tools, next to every other provider's.", "AGU-AGC-GRC"]], [["1", "The description comes first. A risk list about the wrong system means nothing.", ""], ["2", "Then the risk: what's highest, and how it's handled. Transparency here is the one thing never traded away.", ""], ["3", "Then the portfolio. One flaw can sit in many offerings, each with its own clock.", ""], ["", "FedRAMP certifies the offering. Each agency's authorizing official accepts the risk of that agency's use.", "FRD-ANP"]], [["", "Every OCR needs a way to ask questions and push back. The Quarterly Review follows within 3 to 10 business days.", "CCM-OCR-FBM, CCM-QTR-SAR"], ["", "A correction goes back in at evaluation, the far left of the diagram, and you append it. Overwriting would erase the history an assessor checks.", ""], ["", "Federal work is a long game. This loop is how you play it.", ""]], [["1", "You own the joins. The reports share one link. Every other connection exists because you stamped an ID.", ""], ["2", "You owe every clock. But on time is only the floor: together, the reports have to describe one offering.", ""], ["3", "You run the definitive source. If it's wrong, the whole picture to the right of it is wrong.", ""], ["4", "You append the corrections. The history shows what changed, and when.", ""]], [["1", "Assessor findings enter your stream with a clock, like anyone else's.", "VDR-CSO-DET"], ["2", "Most of what you publish is derived. The assessor validates how it's produced, then samples what automation can't judge: your declarations and exceptions.", "IVV-IAS-VIM, IVV-IAS-VEF"], ["3", "Program Certification requires no separate SAP or SAR. The assessor gives you two summaries: one per FedRAMP Practice for the SDR, and an overall one, with failures and disputes, for the CPO. It then verifies you didn't change their meaning.", "IVV-IAS-SUM, IVV-IAS-OSA, IVV-IAS-VIP"], ["4", "An append-only history is what lets the assessor check that nothing was dropped.", ""], ["5", "Before a transformative change, you should have an assessor review its scope and impact wherever human validation is needed. The deliverable is a security assessment report: what the assessor reviewed for this change, how, and what it found. Within 5 business days of finishing validation, you send all parties any new risks and, if applicable, a copy of the report. The rules name it without defining it, so that's our best reading, and the SCN schema has no field for it.", "SCN-TRF-TPR, SCN-TRF-NAV"]], [["1", "These views are enough. Signed records tied to one inventory don't need screenshots.", ""], ["2", "The same three questions from step 6, now asked of real data.", ""], ["3", "The agency's security team uses the same records every day. There's no separate copy for them.", ""], ["4", "The OCR and the Quarterly Review are a scheduled chance to push back, through the loop along the bottom.", "CCM-OCR-FBM, CCM-QTR-SAR"]], [["", "Each numbered hop is a join. The answer holds only if every one of them does.", ""], ["", "On the cards, amber marks a hop no schema field holds.", ""], ["", "Same offering, same quarter. Every name, ID and date is made up, and CVE-2099-0142 doesn't exist.", ""]], [["", "It affects example-thumbnailer below 3.2.0. Does that sound like anything you run? Finding out is the rest of this trace.", ""], ["", "Providers should fix KEVs by the catalog due date, even if they're already fully mitigated.", "VDR-TFR-KEV"]], [["", "The agency has 14 offerings in its GRC and this question for each one.", ""], ["", "You hold the other half: your OCR lists every agency using the offering.", "CCM-OCR-AVL"]], [["", "Every report links to the CPO, so the FedRAMP ID reliably lands here.", ""], ["", "From this hop on, the schemas stop helping. The trace now depends on what you built.", ""]], [["", "Your public service list has to use the same feature names you sell, so the agency can find File preview on it.", "CDS-CSO-SVC"], ["", "If the list doesn't match what you sell, the trace stops here.", ""]], [["", "preview-api takes the request. thumbnail-worker renders the upload.", ""], ["", "The CPO must cover resources and data flows, but its schema has no field for them. Add your own, or this hop lives in someone's head.", "MAS-CSO-IIR, MAS-CSO-FLO"]], [["", "The package sits in the thumbnail-worker:1.8.3 image, running as two tasks.", ""], ["", "preview-api ships the same package but never loads it. Not affected, and the record says why. That distinction only exists at this level.", ""]], [["", "The owner tag on the image names the team, and they acknowledge the same morning.", ""], ["", "CR26 never asks who owns a resource. This join is entirely yours.", ""]], [["", "Detected Feb 12, evaluated Feb 14, inside the 5 days. Reachable, because the worker renders public uploads. Likely exploitable, and the record has to say why: a KEV isn't automatically LEV.", "VER-TFR-EVU, FRD-LEV"], ["", "Class C providers should treat IRV + LEV above PAIN 3 as a reportable incident until it's mitigated to 3 or below. The initial report is due within 1 hour.", "VER-TFR-IRI, IEC-CSO-IIR"], ["", "The same rating gives 4 days from evaluation to mitigate. Turning the feature off the same day beats that clock.", "VDR-TFR-PVR"], ["", "The incident report isn't required to name the CVE. Name it anyway: that's the join between the incident and this finding.", ""]], [["", "File preview off Feb 14. Fixed Feb 20 with an SCN and the final incident report. CPO updated Feb 22. All before Mar 5.", ""], ["", "Every value is a signed, timed record in the trust center. Nobody rebuilt anything.", ""]], [["4", "Your change shipped and the SCN went out, but the service list still shows the old feature.", ""], ["6", "An image never made the inventory, so no finding can land on it.", ""], ["7", "The finding is real and the clock is running, but nobody picks it up.", ""], ["8", "The incident names a CVE the VDT doesn't have. Both reports are on time, and they disagree.", ""], ["!", "The OCR lists a transformative change no SCN announced. It needed notice at least 30 business days before.", "SCN-TRF-NIP"]]], VIEW = {"12": [0, 114.0, 860, 400], "13": [860, 31.0, 860, 400], "14": [860, 48.0, 860, 400], "15": [290.0, 0, 860, 400], "16": [44.0, 0, 860, 400], "17": [0, 10.0, 860, 400], "18": [44.0, 114.0, 860, 400], "19": [290.0, 46.0, 860, 400]}, FULL = [0, 0, 1720, 800], N = STEPS.length, BUILD = 7;
  const svg = document.querySelector('.cr26fig .plate svg');
  const notes = document.getElementById('notes'), nb = document.getElementById('nb');
  let showNotes = true;
  function applyNotes() {
    notes.hidden = !showNotes; nb.setAttribute('aria-pressed', String(showNotes));
    nb.textContent = showNotes ? 'Hide notes' : 'Show notes';
  }
  nb.onclick = () => { showNotes = !showNotes; applyNotes(); };
  applyNotes();
  const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
  let vb = FULL.slice(), anim = 0;
  /* camera: keep the drawing at a readable scale and pan to the active step when the column is narrower than the figure */
  const STEPX = {1: 150, 2: 450, 3: 930, 4: 930, 5: 1360, 6: 1600};
  let VW = 1720;
  const measure = () => { const w = svg.parentNode.clientWidth || 1200; VW = Math.round(Math.min(1720, Math.max(900, w / 0.82))); };
  function fit(t, n) {
    /* one aspect throughout (the figure's own), so the plate never changes height */
    if (VW >= 1720 || !(t[2] === 1720 && t[3] === 800) || STEPX[n] == null) return t.slice();
    return [Math.max(0, Math.min(1720 - VW, STEPX[n] - VW / 2)), 0, VW, VW * 800 / 1720];
  }
  measure(); vb = fit(FULL, 0); svg.setAttribute('viewBox', vb.join(' '));
  window.addEventListener('resize', () => { measure(); vb = fit(VIEW[cur] || FULL, cur); svg.setAttribute('viewBox', vb.join(' ')); });
  function zoomTo(t) {
    cancelAnimationFrame(anim);
    const from = vb.slice(), t0 = performance.now(), dur = reduce ? 0 : 550;
    const step = now => {
      const k = dur ? Math.min(1, (now - t0) / dur) : 1, e = k < .5 ? 2 * k * k : 1 - Math.pow(-2 * k + 2, 2) / 2;
      vb = from.map((v, i) => v + (t[i] - v) * e);
      svg.setAttribute('viewBox', vb.join(' '));
      if (k < 1) anim = requestAnimationFrame(step);
    };
    anim = requestAnimationFrame(step);
  }
  const groups = [...document.querySelectorAll('g.st')];
  const say = document.getElementById('say'), count = document.getElementById('count');
  const prev = document.getElementById('prev'), next = document.getElementById('next');
  const btns = [...document.querySelectorAll('[data-go]')];
  /* Step 0 is the whole figure, as built (step 7); Next then walks it from step 1. */
  let cur = 0;
  function show(n) {
    cur = Math.max(0, Math.min(N, n));
    const at = cur || BUILD;
    for (const g of groups) {
      const st = +g.dataset.step, until = +(g.dataset.until || 99);
      const vis = st <= at && at <= until;
      g.classList.toggle('off', !vis);
      g.classList.toggle('past', vis && cur && cur < BUILD && st < cur);
    }
    btns.forEach(b => { if (cur >= +b.dataset.go && cur <= +b.dataset.end) b.setAttribute('aria-current', 'step'); else b.removeAttribute('aria-current'); });
    prev.disabled = cur === 0; next.disabled = cur === N;
    count.textContent = cur ? cur + ' / ' + N : N + ' steps';
    const [t, line] = cur ? STEPS[cur - 1] : ['The whole picture', ''];
    const b = document.createElement('b'); b.textContent = t + '.';
    say.replaceChildren(b, document.createTextNode(line));
    const ul = document.createElement('ul');
    ul.className = cur >= 11 ? 'amb' : '';
    for (const [m, text, cite] of cur ? NOTES[cur - 1] : []) {
      const li = document.createElement('li'), body = document.createElement('div');
      body.textContent = text;
      if (cite) { const c = document.createElement('span'); c.className = 'cite'; c.textContent = cite; body.append(c); }
      if (m) { const k = document.createElement('span'); k.className = 'mk'; k.textContent = m; li.append(k); }
      li.append(body); ul.append(li);
    }
    notes.replaceChildren(ul);
    zoomTo(fit(VIEW[cur] || FULL, cur));
  }
  prev.onclick = () => show(cur - 1);
  next.onclick = () => show(cur + 1);
  btns.forEach(b => b.onclick = () => show(+b.dataset.go));
  const stage = document.getElementById('stage'), fs = document.getElementById('fs');
  if (!document.fullscreenEnabled) fs.hidden = true;
  fs.onclick = () => { if (document.fullscreenElement) document.exitFullscreen(); else stage.requestFullscreen?.().catch(() => {}); };
  document.getElementById('stage').addEventListener('keydown', e => {
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    const k = e.key;
    if (k === 'ArrowRight' || k === 'PageDown' || k === ' ') { show(cur + 1); e.preventDefault(); }
    else if (k === 'ArrowLeft' || k === 'PageUp') { show(cur - 1); e.preventDefault(); }
    else if (k === 'Home') { show(0); e.preventDefault(); }
    else if (k === 'End') { show(BUILD); e.preventDefault(); }
    else if (k === 'f') fs.click();
    else if (k === 'n') nb.click();
  });
  show(0);
})();
