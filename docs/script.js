const $ = query => document.querySelector(query)
const $$ = query => [...document.querySelectorAll(query)]
const setMenu = (control, open) => {
  control.setAttribute("aria-expanded",String(open))
  if (control.id === "product") $("#productmenu").hidden = !open
  else {
    $("nav").classList.toggle("open",open)
    $("#burger use").setAttribute("href",open ? "#close":"#menu")
  }
}
const closeMenus = () => {setMenu($("#product"),false);setMenu($("#burger"),false)}
for(const button of [$("#product"),$("#burger")]) button.onclick = () => setMenu(button,button.getAttribute("aria-expanded")!=="true")
document.addEventListener('click',event=>{
  if (!event.target.closest('.dropdown')) setMenu($("#product"),false)
  if (!event.target.closest('header') || event.target.closest('a,[data-open]')) closeMenus()
})
document.addEventListener("keydown",e=>{if(e.key==="Escape"){closeMenus();const od=$("dialog[open]");if(od){e.preventDefault();od.close()}}})
let lastDialogOpener=null;
$$("[data-open]").forEach(b=>b.onclick=()=>{lastDialogOpener=b;$("#"+b.dataset.open).showModal()});
$$("dialog").forEach(d=>d.addEventListener("close",()=>{if(lastDialogOpener&&document.contains(lastDialogOpener)){lastDialogOpener.focus({preventScroll:true});lastDialogOpener=null}}))
$$("dialog").forEach(d=>{
  d.querySelector(".close").onclick=()=>d.close()
  d.addEventListener("click",e=>{
    const r=d.getBoundingClientRect()
    if(e.target===d && (e.clientX<r.left||e.clientX>r.right||e.clientY<r.top||e.clientY>r.bottom))d.close()
  })
})
const before=(now,expiry)=>now>expiry
const patch=(now,expiry)=>now>=expiry
const cases=[[9,false],[10,true],[11,true]]
let applied=false,verified=false,view='diff'
function render(){
  const func = ['<b>export function</b> <i>expired</i>(', '  now: number, expiry: number', ') {', ...(applied?['  return now &gt;= expiry;']:['-  return now &gt; expiry;','+  return now &gt;= expiry;']), '}']
  const tests = cases.map(([time,want])=>'expect(<i>expired</i>('+time+', 10)).toBe(<b>'+want+'</b>);')
  $("#code").innerHTML=(view==="diff"?func:tests).map((s,n)=>{
    const mark=/^[+-]/.test(s)
    return '<div class="'+(s.startsWith("-")?"removed":s.startsWith("+")?"added":"")+'"><span>'+(mark?s[0]:n+1)+'</span><code>'+(mark?s.slice(1):s)+'</code></div>'
  }).join('')
  $('#filename').textContent=view==="diff"?"src/session.ts":"test/session.test.ts"
  $('#delta').textContent=view==="tests"?"3 cases":applied?"Applied":"+1  −1"
  $$(".files button").forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.file===view)))
  $("#accept").disabled=!verified
  $("#accept").textContent=applied?"Undo patch":"Apply patch"
  $("#state").textContent=applied?"Patch applied":verified?"Checks passed":"Patch ready"
}
$$(".files button").forEach(b=>b.onclick=()=>{view=b.dataset.file;render()})
$("#run").onclick=()=>{
  const count=fn=>cases.filter(([t,w])=>fn(t,10)===w).length
  const ok=count(patch)
  $("#testresult").textContent="Original "+count(before)+"/3  ·  "+(applied?"Applied":"Proposed")+" "+ok+"/3 passed. At expiry, the session now closes."
  verified=ok===cases.length
  render()
}
function reset(){
  applied=verified=false
  view="diff"
  $("#testresult").textContent=""
  render()
}
$("#accept").onclick=()=>{
  if(applied){reset();$("#testresult").textContent="Change undone. The original demo file is restored."}
  else if(verified){applied=true;view='diff';$("#testresult").textContent="Applied to the demo file. All three checks passed.";render()}
}
$("#reset").onclick=reset
render()
const stages=[
 ['Give the fix its own branch.','A session should close at ten seconds. SSANJ works on the expiry check in a separate Git worktree, so your unfinished edits can stay where they are.'],
 ['See who feels the change.','The What If prototype traces imports to flag affected callers and tests. For the expiry fix, a before-and-after example shows which request changes from active to expired.'],
 ['Test both sides of the boundary.','At nine seconds, the session should still work. At ten and eleven, it should expire. Run all three checks on both versions and inspect the result.'],
 ['Keep the decision with the project.','Project DNA can record a rule you approve. Intent Guard checks the patch against that rule and flags changes to protected files.'],
 ['Take back just this edit.','If the rule changes, undo the expiry patch while keeping your other work. The recovery prototype uses checkpoints to track edits across interrupted tasks.']
]
function selectIn(selector,button) {
  $$(selector).forEach(b=>b.setAttribute('aria-pressed',String(b===button)))
}
function stage(b){
  selectIn('[data-stage]',b)
  const [title,text]=stages[Number(b.dataset.stage)]
  $('#example').innerHTML='<h3>'+title+'</h3><p>'+text+'</p>'
}
$$('[data-stage]').forEach(b=>b.onclick=()=>stage(b))
stage($('[data-stage]'))
function updateClock(){
  const t=Number($('#clock').value)
  $('#seconds').textContent=t+' s'
  for (const [key,fn] of [['oldStatus',before],['newStatus',patch]]){
    const expired=fn(t,10)
    $('#'+key).classList.toggle('expired',expired)
    $('#'+key).textContent=expired?'Expired':'Active'
  }
  $('#outcome').textContent=t===10?'Only the proposed version expires the session at 10 seconds.':t<10?'Both versions keep the session active.':'Both versions have ended the session.'
}
$('#clock').oninput=updateClock
$('#reset').onclick=()=>{reset();$('#clock').value='10';updateClock()}
updateClock()
$$('[data-rival]').forEach(b=>b.onclick=()=>{
  selectIn('[data-rival]',b)
  $$('.match').forEach(m=>m.hidden=m.id!=='rival'+b.dataset.rival)
})
$$('[data-filter]').forEach(b=>b.onclick=()=>{
  selectIn('[data-filter]',b)
  let count=0
  $$('[data-outcome]').forEach(r=>{
    r.hidden=b.dataset.filter!=='all'&&r.dataset.outcome!==b.dataset.filter
    if(!r.hidden)count++
  })
  $('#numrows').textContent=count+' issues'
})
function scrollState(){$('header').classList.toggle('stuck',window.scrollY>15)}
addEventListener('scroll',scrollState,{passive:true})
scrollState()

