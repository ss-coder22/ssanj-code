(() => {
  const labs = {
    race: ['What If', 'Can “oil” replace “olive”?', 'Replay a slow first request. Compare the original code with a fix that checks which search is current before showing results.', 'Swap arrival order', 'Restore slow request'],
    guard: ['Intent Guard', 'Block a change outside the brief.', 'The agent can edit the search handler. A proposed change to a protected file must be removed before the patch can proceed.', 'Remove blocked edit', 'Add blocked edit'],
    dna: ['Project DNA', 'Keep the reason for the fix.', 'A reviewer can approve a decision for this branch. Later work can use that rule without treating a model suggestion as team policy.', 'Approve decision', 'Withdraw approval'],
    worlds: ['Parallel Worlds', 'Which patch survives both tests?', 'Compare a typing delay with a request ID check in two isolated workspaces. A pause can reduce calls, but response order can still change.', 'Run both fixes', 'Reset checks'],
    twin: ['Digital Twin · Exploratory', 'Rehearse a slow network.', 'Use a repeatable set of 24 synthetic searches. Change the delays to see how often the wrong result would appear. No production traffic is involved.', 'Increase delay', 'Use normal delay'],
    timeline: ['Time Machine', 'Undo the patch. Keep the notes.', 'Compare the starting files, the agent’s patch and a teammate’s later edit. Restore only the search handler and keep the new notes.', 'Undo search patch', 'Reapply patch'],
    guide: ['Companion · Desktop preview', 'Point out the check that failed.', 'Highlight the failing case in a sample test window. This illustration stays inside the page. A physical mixed-scale display test is pending.', 'Highlight failure', 'Clear highlight']
  }
  const checks = [ [60,130],[340,130] ]
  // Inputs represent response arrival times. The newer query was sent second.
  function search([first,second],guarded) {
    return guarded || first < second ? 'olive' : 'oil'
  }
  function samples(long) {
    let seed=777
    const next=()=>((seed=(seed*16807)%2147483647)/2147483647)
    return Array.from({length:24},()=>[Math.round(30+next()*(long?520:150)), Math.round(100+next()*120)])
  }
  const row=(name,value,style='')=>'<div class="labrow"><span>'+name+'</span><b class="'+style+'">'+value+'</b></div>'
  const track=(name,time,delay)=>'<div class="request"><code>'+name+'</code><span><i style="left:'+delay+'%;width:'+(time/3.6-delay)+'%"></i></span><b>'+time+' ms</b></div>'
  let active='race', alt=false
  function updateLab(){
    const [name,headline,description,act,undo]=labs[active]
    $('#labstatus').textContent='SSANJ '+name
    $('#labtitle').textContent=headline
    $('#labdesc').textContent=description
    $('#labact').textContent=alt?undo:act
    let body='', note=''
    switch(active) {
      case 'race': {
        const t=checks[alt?0:1]
        const initial=search(t,false)
        body=track('oil',t[0],0)+track('olive',t[1],12)+'<div class="pair">'+row('Original',initial,alt?'good':'bad')+row('With fix',search(t,true),'good')+'</div>'
        note=alt?'Both versions show the latest search.':'The older response wins only in the original.'
        break
      }
      case 'guard':
        body=row('src/results.ts','Allowed','good')+row('USER_NOTES.md',alt?'Unchanged':'Protected',alt?'good':'bad')+row('Review',alt?'In scope':'Blocked',alt?'good':'bad')
        note=alt?'Only the search handler will change.':'The patch touches a protected file.'
        break
      case 'dna':
        body=row('Branch','fix/search')+'<div class="rule">“Only the newest search may change the visible results.”</div>'+row('Decision',alt?'Approved':'Suggested',alt?'good':'')
        note=alt?'Approved for this sample branch only.':'Waiting for a human reviewer.'
        break
      case 'worlds': {
        const count=g=>checks.filter(t=>search(t,g)==='olive').length
        body=row('A · Debounce only',alt?count(false)+'/2 passed':'Ready',alt?'bad':'')+row('B · Request ID',alt?count(true)+'/2 passed':'Ready',alt?'good':'')+row('Cases','In order + late reply')
        note=alt?'B keeps “olive” in both cases.':'Both candidates use the same arrival times.'
        break
      }
      case 'twin': {
        const runs=samples(alt), stale=runs.filter(t=>search(t,false)==='oil').length
        body='<div class="samplebars" aria-hidden="true">'+runs.map(t=>'<i class="'+(search(t,false)==='oil'?'late':'')+'" style="height:'+Math.round(t[0]/5.5)+'%"></i>').join('')+'</div>'+row('Stale results',stale+' of 24','bad')+row('With request ID',runs.filter(t=>search(t,true)==='oil').length+' of 24','good')
        note='Seed 777 · Synthetic '+(alt?'slow':'normal')+' network. No real load estimate.'
        break
      }
      case 'timeline':
        body=row('results.ts',alt?'Original':'Request ID check')+row('USER_NOTES.md','Team edit kept','good')+row('Checks',alt?'Stale, rerun needed':'2/2 passed',alt?'bad':'good')
        note=alt?'The old test result no longer applies.':'The patch and team edit are separate.'
        break
      case 'guide':
        body='<div class="guideframe '+(alt?'spot':'')+'">'+row('search.test.ts','Test explorer')+row('In-order replies','Pass','good')+row('Late first reply','Fail','bad')+'</div>'
        note=alt?'The first reply overwrote the newer query.':'No screen access or device permissions required.'
    }
    $('#labstage').innerHTML=body
    $('#labresult').textContent=note
  }
  function showLab(key){
    active=key
    alt=false
    selectIn('[data-lab]',$('[data-lab="'+key+'"]'))
    updateLab()
  }
  $$('[data-lab]').forEach(b=>b.onclick=()=>showLab(b.dataset.lab))
  $$('[data-show]').forEach(a=>a.onclick=()=>showLab(a.dataset.show))
  $('#labreset').onclick=()=>showLab(active)
  $('#labact').onclick=()=>{alt=!alt;updateLab()}
  updateLab()

  const metrics=[
    ['Median warm query','24.95 ms','30 queries against an existing index. This excludes model generation.'],
    ['Median cold build','51.1 s','Three complete builds took 50.4, 51.1 and 53.7 seconds.'],
    ['Incremental refresh','1 file','The index refreshed one changed file. The probe ranked first in the next search.']
  ]
  function metric(b){
    selectIn('[data-metric]',b)
    const id=Number(b.dataset.metric)
    const [label,value,note]=metrics[id]
    $('#statname').textContent=label
    $('#statvalue').textContent=value
    $('#statnote').textContent=note
    $('#indexbars').innerHTML=id===1?[50.4,51.1,53.7].map(v=>'<i style="width:'+v/54*100+'%"></i>').join(''):''
  }
  $$('[data-metric]').forEach(b=>b.onclick=()=>metric(b))
  metric($('[data-metric]'))
  let step=0
  function job(){
    const tasks=['Index repository','Run search tests','Prepare review']
    $('#checkpoint').innerHTML=tasks.map((task,i)=>row(task,i===0?(step?'Checkpoint kept':'Complete'):i<=step?'Complete':i===step+1?'Interrupted':'Waiting',i<=step?'good':i===step+1?'bad':'')).join('')
    $('#resume').textContent=step===2?'Review ready':'Resume job'
    $('#resume').disabled=step===2
  }
  $('#resume').onclick=()=>{step=2;job()}
  $('#restart').onclick=()=>{step=0;job()}
  job()
})()

;
// Brought-forward deep links, 6 install commands & 15 desktop companions
;(() => {
  const INSTALL_CMDS = {
    cli: "npm i -g https://github.com/ss-coder22/ssanj-code/releases/download/v3.4.0/ssanj-code-3.4.0.tgz",
    dots: "ssanj --dots-daemon",
    companion: "ssanj --companion",
    vscode: "code --install-extension ssanj-code-acp-3.1.1.vsix",
    eval: "ssanj --eval",
    bench: "ssanj --benchmark"
  };
  const PETS_15 = [
    ["apex-croc","01. Apex Crocodile","Jaw Snap & Blink"],
    ["hammerhead","02. Hammerhead Shark","Fin Weave & Glide"],
    ["mosasaurus","03. Mosasaurus","Submerged Surge"],
    ["pteranodon","04. Pteranodon","Crested Wing Flap"],
    ["spinosaurus","05. Spinosaurus","Sail Ripple & Prowl"],
    ["emperor-scorpion","06. Emperor Scorpion","Pincer Guard"],
    ["obsidian-wyvern","07. Obsidian Wyvern","Horned Hover"],
    ["armored-pangolin","08. Armored Pangolin","Armor Tuck & Roll"],
    ["luna-moth","09. Luna Moth","Wing Flutter"],
    ["manta-ray","10. Manta Ray","Stealth Glide"],
    ["axolotl","11. Axolotl","Coral Gill Pulse"],
    ["neon-jellyfish","12. Neon Jellyfish","Bell Pulse & Drift"],
    ["fruit-bat","13. Fruit Bat","Ear Twitch & Hover"],
    ["obsidian-wolf","14. Obsidian Wolf Pup","Tail Wag & Hop"],
    ["capybara","15. Capybara","Zen Orb Balance"]
  ];

  async function copyWithFallback(inputEl, statusEl) {
    if (!inputEl) return;
    const val = inputEl.value;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(val);
        if (statusEl) statusEl.textContent = "Copied to clipboard.";
        return;
      }
    } catch {}
    inputEl.focus();
    inputEl.select();
    if (statusEl) statusEl.textContent = "Clipboard unavailable — command selected for Ctrl+C / Cmd+C.";
  }

  const cmdInput = document.getElementById("install-cmd-input");
  const cmdStatus = document.getElementById("install-cmd-status");
  document.querySelectorAll("[data-cmdkey]").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-cmdkey]").forEach(b => b.setAttribute("aria-pressed", String(b === btn)));
      if (cmdInput) cmdInput.value = INSTALL_CMDS[btn.dataset.cmdkey] || INSTALL_CMDS.cli;
      if (cmdStatus) cmdStatus.textContent = "";
    });
  });
  const cmdCopyBtn = document.getElementById("install-cmd-copy");
  if (cmdCopyBtn) cmdCopyBtn.addEventListener("click", () => copyWithFallback(cmdInput, cmdStatus));

  const petGrid = document.getElementById("pet-selector-grid");
  const petInput = document.getElementById("companion-cmd-input");
  const petStatus = document.getElementById("companion-cmd-status");
  if (petGrid && petInput) {
    PETS_15.forEach(([id, label, anim], idx) => {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "petbtn";
      b.setAttribute("aria-pressed", String(idx === 0));
      b.innerHTML = "<b>" + label + "</b><small>" + anim + "</small>";
      b.addEventListener("click", () => {
        petGrid.querySelectorAll(".petbtn").forEach(x => x.setAttribute("aria-pressed", String(x === b)));
        petInput.value = "/companion select " + id;
        if (petStatus) petStatus.textContent = "Selected " + label + ".";
      });
      petGrid.appendChild(b);
    });
  }
  const petCopyBtn = document.getElementById("companion-cmd-copy");
  if (petCopyBtn) petCopyBtn.addEventListener("click", () => copyWithFallback(petInput, petStatus));

  function handleDeepHash() {
    const h = location.hash;
    if (h === "#companions") {
      const guideBtn = document.querySelector('[data-lab="guide"]');
      if (guideBtn) guideBtn.click();
      const det = document.getElementById("companions");
      if (det) det.open = true;
    } else if (h === "#terminal-demo") {
      const det = document.getElementById("terminal-demo");
      if (det) det.open = true;
    } else if (h === "#architecture") {
      const det = document.getElementById("architecture");
      if (det) det.open = true;
    }
  }
  addEventListener("hashchange", handleDeepHash);
  handleDeepHash();
})();
