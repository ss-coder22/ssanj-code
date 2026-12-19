(() => {
  const html = document.documentElement
  const pref = matchMedia('(prefers-reduced-motion: reduce)')
  const hero = $('.hero'), mountain = $('.landscape'), heading = $('.headline')
  const meter = $('.reading'), forest = $('#future'), wheel = $('.rings')
  const rings = $$('.orbit'), stops = $$('.road li')
  const links = $$('nav > a[href^="#"]')
  const sections = links.map(link => $(link.hash))
  const rise = $$('.overline:not(dialog .overline), .intro, .explorer, .workbench, .insight, .scalegrid>div, .security h2, .compare h2, .comparelead, .toolbuttons, .results article, .chart .bar i, .vision h2, .vision p, .faqwrap h2, .end .content')
  const seen = new WeakSet()
  const ongoing = new Set()
  let paused, queued = false
  const clamp = v => Math.max(0, Math.min(1,v))
  const visible = (rect, height) => rect.top < height && rect.bottom>0
  function draw(){
    queued=false
    const y=Math.max(0, window.scrollY), view=window.innerHeight
    const active=sections.findIndex(el=>{
      const box=el.getBoundingClientRect()
      return box.top<=view*.36 && box.bottom>view*.36
    })
    links.forEach((link,n)=>{
      if(n===active) link.setAttribute('aria-current','location')
      else link.removeAttribute('aria-current')
    })
    if(paused) return
    const span=Math.max(1,html.scrollHeight-view)
    const heroHeight=hero.offsetHeight
    const woods=forest.getBoundingClientRect()
    const hub=wheel.getBoundingClientRect()
    const steps=stops.map(node=>node.getBoundingClientRect())
    meter.style.transform='scaleX('+clamp(y/span)+')'
    if(y<=heroHeight+60){
      const p=clamp(y/heroHeight)
      mountain.style.transform='translate3d(0,'+p*10+'%,0) scale('+(1+.16*p)+')'
      heading.style.transform='translate3d(0,'+(-p*52)+'px,0)'
    }
    if(visible(woods,view)) {
      const t=clamp((view-woods.top)/(view+woods.height))
      forest.style.setProperty('--trees', (t-.5)*16+'%')
    }
    if(visible(hub,view)){
      const t=clamp((view-hub.top)/(view+hub.height))
      rings.forEach((ring,i)=>{if(i%2) ring.style.transform='rotate('+(i===1?32+168*t:90-210*t)+'deg)'})
    }
    steps.forEach((rect,i)=>{
      const progress=(view*.53-rect.top)/Math.max(1,rect.height)
      stops[i].style.setProperty('--step-fill',clamp(progress))
      stops[i].classList.toggle('reached',progress>=0)
    })
  }
  function schedule(){
    if(!queued){queued=true;requestAnimationFrame(draw)}
  }
  function reveal(entries) {
    for(const entry of entries){
      if(!entry.isIntersecting)continue
      const el=entry.target
      observer.unobserve(el)
      if(seen.has(el))continue
      seen.add(el)
      if(paused || !el.animate || el.matches(':focus-within') || entry.boundingClientRect.top<80)continue
      const bar=el.matches('.bar i'), block=el.matches('.explorer,.workbench')
      const stagger=el.matches('article,.scalegrid>div')?[...el.parentElement.children].indexOf(el):0
      const enter=bar?{transform:'scaleX(0)',transformOrigin:'left'}:{
        opacity:.12,transform:'translate3d(0,'+(block?44:24)+'px,0) scale('+(block ? .974 : 1)+')'
      }
      const end=bar?{transform:'scaleX(1)',transformOrigin:'left'}:{opacity:1,transform:'none'}
      const a=el.animate([enter,end],{duration:bar?900:block?760:580,delay:stagger*80,fill:'backwards',easing:'cubic-bezier(.19,.76,.23,1)'})
      ongoing.add(a)
      a.onfinish=a.oncancel=()=>ongoing.delete(a)
    }
  }
  const observer='IntersectionObserver' in window?new IntersectionObserver(reveal,{rootMargin:'0px 0px -4% 0px',threshold:0}):null
  function motion(off){
    paused=off
    document.body.classList.toggle('paused',off)
    document.body.classList.toggle('motion-opt-in',!off)
    const label=off?'Enable motion':'Pause motion'
    $('#motion use').setAttribute('href',off?'#play':'#pause')
    $('#motion').setAttribute('aria-label',label)
    $('#motion').title=label
    $('#footer-motion').textContent=label
    if(off){
      ongoing.forEach(a=>a.cancel())
      for (const el of [mountain,heading,...rings])el.style.removeProperty('transform')
      forest.style.removeProperty('--trees')
    }
    schedule()
  }
  let saved
  try {saved=sessionStorage.getItem('ssanj-motion')}catch{}
  motion(pref.matches||saved==='off')
  if(observer)rise.forEach(el=>observer.observe(el))
  for(const b of [$('#motion'),$('#footer-motion')])b.onclick=()=>{
    motion(!paused)
    try{sessionStorage.setItem('ssanj-motion',paused?'off':'on')}catch{}
  }
  pref.addEventListener('change',e=>motion(e.matches))
  addEventListener('scroll',schedule,{passive:true})
  addEventListener('resize',schedule)
  addEventListener('pageshow',schedule)
  if('ResizeObserver' in window)new ResizeObserver(schedule).observe(document.body)
})()
