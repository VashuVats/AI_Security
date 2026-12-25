/* AI Security Academy · Deep dive helpers
   Each academy/deep-N.js file adds window.ACADEMY.deep[level] = {
     intro,                         optional one-line framing
     chapters:[{t,min,html}],       in-depth chapters that go past the Learn room
     scenario:{t,brief,debrief,phases:[{t,time,html,q,o:[[choice,points,feedback],...]}]},
     exam:[{q,o:[...],a,pts,why}],  harder, weighted scenario questions
     rubric:{task,criteria:[{c,w,levels:[beginning,developing,proficient,expert]}]},
     instructor                     optional teaching notes and common misconceptions
   }
   The academy.html "Deep dive" room renders it and grades it (scenario 30%, questions 40%, rubric 30%). */
(function(){
const A=window.ACADEMY=window.ACADEMY||{content:{},explainers:{}};
A.deep=A.deep||{};
const esc=s=>String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const code=(s,label)=>`<div class="code">${label?`<span class="codelabel">${esc(label)}</span>`:""}<button data-copy>Copy</button><pre style="margin:0">${esc(s.trim())}</pre></div>`;
A.H={
 esc,code,
 py:s=>code(s,"Python"),sh:s=>code(s,"Terminal"),yaml:s=>code(s,"YAML"),json:s=>code(s,"JSON"),kql:s=>code(s,"KQL"),spl:s=>code(s,"SPL"),txt:(s,l)=>code(s,l||"Text"),
 cyber:(t,b)=>`<div class="callout cyber"><b>${t}</b>${b}</div>`,
 note:(t,b)=>`<div class="callout"><b>${t}</b>${b}</div>`,
 warn:(t,b)=>`<div class="callout warn"><b>${t}</b>${b}</div>`,
 /* table: header row array, then body rows */
 table:(head,rows)=>`<div class="tablewrap"><table class="stack"><thead><tr>${head.map(h=>`<th>${h}</th>`).join("")}</tr></thead><tbody>${rows.map(r=>`<tr>${r.map(c=>`<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`,
 /* worked example: numbered steps with a heading */
 steps:(list)=>list.map(([t,h],i)=>`<div class="step"><span class="k">${i+1}</span><div><b class="stt">${t}</b>${h}</div></div>`).join(""),
 /* go deeper: [title,url] */
 src:list=>`<div class="sources"><b>Primary sources</b><ul>${list.map(([t,u])=>`<li><a href="${u}" target="_blank" rel="noopener">${t}</a></li>`).join("")}</ul></div>`,
 /* standard four-level rubric row */
 crit:(c,w,l1,l2,l3,l4)=>({c,w,levels:[l1,l2,l3,l4]}),
 /* exam item: correct answer index a */
 q:(q,o,a,why,pts)=>({q,o,a,why,pts:pts||1}),
 /* scenario phase */
 ph:(t,time,html,q,o)=>({t,time,html,q,o})
};
})();
