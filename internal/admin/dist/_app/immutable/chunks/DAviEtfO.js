var lr=Object.defineProperty;var Lt=s=>{throw TypeError(s)};var ir=(s,e,a)=>e in s?lr(s,e,{enumerable:!0,configurable:!0,writable:!0,value:a}):s[e]=a;var ce=(s,e,a)=>ir(s,typeof e!="symbol"?e+"":e,a),dr=(s,e,a)=>e.has(s)||Lt("Cannot "+a);var P=(s,e,a)=>(dr(s,e,"read from private field"),a?a.call(s):e.get(s)),te=(s,e,a)=>e.has(s)?Lt("Cannot add the same private member more than once"):e instanceof WeakSet?e.add(s):e.set(s,a);import"./C5uZMXde.js";import{E as cr,V as ur,g as x,k as t,l as c,h as $t,z as y,f as b,a as u,e as at,p as st,U as tt,j as Ye,b as nt,a5 as Ut,q as f,s as h,o as L,r as v,t as K,d as D,m as T,c as N,x as ue,w as $e,a6 as vr}from"./C8zP7Knz.js";import{B as fr,l as _,b as w,p as Dt,i as j,a as hr,s as pr}from"./CvjDL7zc.js";import{I as k,j as M,s as de,f as ot,d as Ae,g as Je,a as ie,r as ze,b as Te,L as mr,c as Et,A as br,t as Xe,o as gr}from"./C8uyfrCB.js";import{b as yt,c as qt}from"./Bf-uC4C4.js";import{s as yr,g as gt}from"./0hhXUSmK.js";function xt(s,e,...a){var n=new fr(s);cr(()=>{const o=e()??null;n.ensure(o,o&&(d=>o(d,...a)))},ur)}const xr=()=>{const s=yr;return{page:{subscribe:s.page.subscribe},navigating:{subscribe:s.navigating.subscribe},updated:s.updated}},$r={subscribe(s){return xr().page.subscribe(s)}};var Le,De,Ee,qe;class _r{constructor(){te(this,Le,x(null));te(this,De,x(!1));te(this,Ee,x(0));te(this,qe,x($t(Date.now())));ce(this,"es",null);ce(this,"retryTimer",null);ce(this,"tickTimer",null);ce(this,"retryDelayMs",1500);ce(this,"refCount",0)}get data(){return t(P(this,Le))}set data(e){c(P(this,Le),e,!0)}get connected(){return t(P(this,De))}set connected(e){c(P(this,De),e,!0)}get lastUpdateMs(){return t(P(this,Ee))}set lastUpdateMs(e){c(P(this,Ee),e,!0)}get nowMs(){return t(P(this,qe))}set nowMs(e){c(P(this,qe),e,!0)}get secondsAgo(){return this.lastUpdateMs?Math.max(0,Math.floor((this.nowMs-this.lastUpdateMs)/1e3)):0}get isStale(){return this.lastUpdateMs>0&&this.secondsAgo>20}get freshnessLabel(){if(!this.lastUpdateMs)return this.connected?"Connecting…":"Offline";const e=this.secondsAgo;return e<8?"Live":e<60?`Updated ${e}s ago`:`Stale (${Math.floor(e/60)}m ago)`}connect(){this.refCount++,!this.es&&(this.tickTimer||(this.tickTimer=setInterval(()=>{this.nowMs=Date.now()},1e3)),this.openStream())}disconnect(){this.refCount=Math.max(0,this.refCount-1),!(this.refCount>0)&&this.teardown()}openStream(){this.retryTimer&&(clearTimeout(this.retryTimer),this.retryTimer=null),this.es&&(this.es.close(),this.es=null);const e=new EventSource("/sse/cluster");this.es=e,e.onopen=()=>{this.connected=!0,this.retryDelayMs=1500};const a=n=>{try{const o=JSON.parse(n);Array.isArray(o.nodes)&&(o.nodes=[...o.nodes].sort((d,r)=>d.id.localeCompare(r.id))),this.data=o,this.lastUpdateMs=Date.now(),this.nowMs=this.lastUpdateMs,this.connected=!0}catch{}};e.addEventListener("cluster",n=>{a(n.data)}),e.onmessage=n=>{a(n.data)},e.onerror=()=>{if(this.connected=!1,e.close(),this.es===e&&(this.es=null),this.refCount>0){const n=this.retryDelayMs;this.retryDelayMs=Math.min(3e4,Math.round(this.retryDelayMs*1.8)),this.retryTimer=setTimeout(()=>this.openStream(),n)}}}teardown(){this.retryTimer&&(clearTimeout(this.retryTimer),this.retryTimer=null),this.tickTimer&&(clearInterval(this.tickTimer),this.tickTimer=null),this.es&&(this.es.close(),this.es=null),this.connected=!1}}Le=new WeakMap,De=new WeakMap,Ee=new WeakMap,qe=new WeakMap;const xe=new _r;function wr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["path",{d:"M5 12h14"}],["path",{d:"m12 5 7 7-7 7"}]];k(s,w({name:"arrow-right"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function kr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["path",{d:"M3 3v16a2 2 0 0 0 2 2h16"}],["path",{d:"M18 17V9"}],["path",{d:"M13 17V5"}],["path",{d:"M8 17v-3"}]];k(s,w({name:"chart-column"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Mr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["path",{d:"m6 9 6 6 6-6"}]];k(s,w({name:"chevron-down"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Nr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["circle",{cx:"12",cy:"12",r:"10"}],["line",{x1:"12",x2:"12",y1:"8",y2:"12"}],["line",{x1:"12",x2:"12.01",y1:"16",y2:"16"}]];k(s,w({name:"circle-alert"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Pr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["circle",{cx:"12",cy:"12",r:"10"}],["path",{d:"m9 12 2 2 4-4"}]];k(s,w({name:"circle-check"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Cr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["path",{d:"M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z"}]];k(s,w({name:"cloud"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Sr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["rect",{width:"16",height:"16",x:"4",y:"4",rx:"2"}],["rect",{width:"6",height:"6",x:"9",y:"9",rx:"1"}],["path",{d:"M15 2v2"}],["path",{d:"M15 20v2"}],["path",{d:"M2 15h2"}],["path",{d:"M2 9h2"}],["path",{d:"M20 15h2"}],["path",{d:"M20 9h2"}],["path",{d:"M9 2v2"}],["path",{d:"M9 20v2"}]];k(s,w({name:"cpu"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Ar(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["ellipse",{cx:"12",cy:"5",rx:"9",ry:"3"}],["path",{d:"M3 5V19A9 3 0 0 0 21 19V5"}],["path",{d:"M3 12A9 3 0 0 0 21 12"}]];k(s,w({name:"database"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function zr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["circle",{cx:"12",cy:"12",r:"10"}],["path",{d:"M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"}],["path",{d:"M2 12h20"}]];k(s,w({name:"globe"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Tr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["circle",{cx:"12",cy:"12",r:"10"}],["path",{d:"M12 16v-4"}],["path",{d:"M12 8h.01"}]];k(s,w({name:"info"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Lr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["path",{d:"M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"}],["circle",{cx:"16.5",cy:"7.5",r:".5",fill:"currentColor"}]];k(s,w({name:"key-round"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Dr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["path",{d:"m15.5 7.5 2.3 2.3a1 1 0 0 0 1.4 0l2.1-2.1a1 1 0 0 0 0-1.4L19 4"}],["path",{d:"m21 2-9.6 9.6"}],["circle",{cx:"7.5",cy:"15.5",r:"5.5"}]];k(s,w({name:"key"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Er(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["rect",{width:"7",height:"9",x:"3",y:"3",rx:"1"}],["rect",{width:"7",height:"5",x:"14",y:"3",rx:"1"}],["rect",{width:"7",height:"9",x:"14",y:"12",rx:"1"}],["rect",{width:"7",height:"5",x:"3",y:"16",rx:"1"}]];k(s,w({name:"layout-dashboard"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function qr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["path",{d:"M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"}],["polyline",{points:"16 17 21 12 16 7"}],["line",{x1:"21",x2:"9",y1:"12",y2:"12"}]];k(s,w({name:"log-out"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Or(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["line",{x1:"4",x2:"20",y1:"12",y2:"12"}],["line",{x1:"4",x2:"20",y1:"6",y2:"6"}],["line",{x1:"4",x2:"20",y1:"18",y2:"18"}]];k(s,w({name:"menu"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Ur(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["rect",{width:"20",height:"14",x:"2",y:"3",rx:"2"}],["line",{x1:"8",x2:"16",y1:"21",y2:"21"}],["line",{x1:"12",x2:"12",y1:"17",y2:"21"}]];k(s,w({name:"monitor"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Ir(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["path",{d:"M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"}]];k(s,w({name:"moon"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function jr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["rect",{x:"16",y:"16",width:"6",height:"6",rx:"1"}],["rect",{x:"2",y:"16",width:"6",height:"6",rx:"1"}],["rect",{x:"9",y:"2",width:"6",height:"6",rx:"1"}],["path",{d:"M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3"}],["path",{d:"M12 12V8"}]];k(s,w({name:"network"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Kr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["rect",{width:"18",height:"18",x:"3",y:"3",rx:"2"}],["path",{d:"M9 3v18"}],["path",{d:"m16 15-3-3 3-3"}]];k(s,w({name:"panel-left-close"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Fr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["rect",{width:"18",height:"18",x:"3",y:"3",rx:"2"}],["path",{d:"M9 3v18"}],["path",{d:"m14 9 3 3-3 3"}]];k(s,w({name:"panel-left-open"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Ot(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["circle",{cx:"11",cy:"11",r:"8"}],["path",{d:"m21 21-4.3-4.3"}]];k(s,w({name:"search"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Vr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["rect",{width:"20",height:"8",x:"2",y:"2",rx:"2",ry:"2"}],["rect",{width:"20",height:"8",x:"2",y:"14",rx:"2",ry:"2"}],["line",{x1:"6",x2:"6.01",y1:"6",y2:"6"}],["line",{x1:"6",x2:"6.01",y1:"18",y2:"18"}]];k(s,w({name:"server"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Gr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["path",{d:"M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"}],["circle",{cx:"12",cy:"12",r:"3"}]];k(s,w({name:"settings"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Rr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["path",{d:"M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"}],["path",{d:"M12 8v4"}],["path",{d:"M12 16h.01"}]];k(s,w({name:"shield-alert"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Hr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["circle",{cx:"12",cy:"12",r:"4"}],["path",{d:"M12 2v2"}],["path",{d:"M12 20v2"}],["path",{d:"m4.93 4.93 1.41 1.41"}],["path",{d:"m17.66 17.66 1.41 1.41"}],["path",{d:"M2 12h2"}],["path",{d:"M20 12h2"}],["path",{d:"m6.34 17.66-1.41 1.41"}],["path",{d:"m19.07 4.93-1.41 1.41"}]];k(s,w({name:"sun"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Br(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["path",{d:"m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"}],["path",{d:"M12 9v4"}],["path",{d:"M12 17h.01"}]];k(s,w({name:"triangle-alert"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Wr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["path",{d:"M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"}],["circle",{cx:"12",cy:"7",r:"4"}]];k(s,w({name:"user"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function rt(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["path",{d:"M18 6 6 18"}],["path",{d:"m6 6 12 12"}]];k(s,w({name:"x"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}function Qr(s,e){const a=_(e,["children","$$slots","$$events","$$legacy"]);/**
 * @license lucide-svelte v0.479.0 - ISC
 *
 * ISC License
 *
 * Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part of Feather (MIT). All other copyright (c) for Lucide are held by Lucide Contributors 2022.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 */const n=[["path",{d:"M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"}]];k(s,w({name:"zap"},()=>a,{get iconNode(){return n},children:(o,d)=>{var r=y(),l=b(r);M(l,e,"default",{}),u(o,r)},$$slots:{default:!0}}))}var Oe;class Zr{constructor(){te(this,Oe,x($t([])));ce(this,"nextId",0);ce(this,"timers",new Map)}get items(){return t(P(this,Oe))}set items(e){c(P(this,Oe),e,!0)}add(e,a,n){const o=++this.nextId,d=(n==null?void 0:n.timeoutMs)??(e==="error"?7e3:4e3),r={id:o,variant:e,message:a,actionLabel:n==null?void 0:n.actionLabel,onAction:n==null?void 0:n.onAction,timeoutMs:d};if(this.items=[...this.items.slice(-4),r],d>0){const l=setTimeout(()=>this.dismiss(o),d);this.timers.set(o,l)}return o}success(e){return this.add("success",e)}error(e){return this.add("error",e)}warning(e){return this.add("warning",e)}info(e){return this.add("info",e)}runAction(e){const a=this.items.find(n=>n.id===e);if(a!=null&&a.onAction)try{a.onAction()}catch(n){console.error("Toast action failed:",n)}this.dismiss(e)}dismiss(e){const a=this.timers.get(e);a&&(clearTimeout(a),this.timers.delete(e)),this.items=this.items.filter(n=>n.id!==e)}}Oe=new WeakMap;const et=new Zr;var Jr=N('<p class="mt-0.5 text-xs" style="color: var(--text-muted);"> </p>'),Xr=N('<div class="flex items-center justify-end gap-2 border-t px-5 py-3.5" style="border-color: var(--border); background: var(--bg-raised);"><!></div>'),Yr=N('<div class="fixed inset-0 z-[500] flex items-center justify-center p-4" style="background: var(--bg-overlay);"><button type="button" class="fixed inset-0 cursor-default" aria-label="Close dialog" tabindex="-1"></button> <div role="dialog" aria-modal="true" tabindex="-1" style="background: var(--bg-surface); border-color: var(--border-strong);"><div class="flex items-start justify-between gap-4 border-b px-5 py-4" style="border-color: var(--border);"><div><h2 class="text-base font-semibold" style="color: var(--text-primary);"> </h2> <!></div> <button type="button" class="btn-ghost rounded-md p-1.5" aria-label="Close dialog"><!></button></div> <div class="flex-1 overflow-y-auto px-5 py-4"><!></div> <!></div></div>');function It(s,e){st(e,!0);let a=Dt(e,"subtitle",3,""),n=Dt(e,"size",3,"md"),o=x(null),d=null;const r=`modal-title-${Math.random().toString(36).slice(2,9)}`,l={sm:"max-w-md",md:"max-w-lg",lg:"max-w-2xl",xl:"max-w-4xl"};tt(()=>{if(!e.open)return;d=document.activeElement instanceof HTMLElement?document.activeElement:null;const C=requestAnimationFrame(()=>{if(!t(o))return;(t(o).querySelector('button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])')??t(o)).focus()});return()=>{cancelAnimationFrame(C),d==null||d.focus()}});function W(C){if(e.open){if(C.key==="Escape"){C.preventDefault(),e.onClose();return}if(C.key==="Tab"&&t(o)){const S=Array.from(t(o).querySelectorAll('button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'));if(S.length===0)return;const F=S[0],$=S[S.length-1];C.shiftKey&&document.activeElement===F?(C.preventDefault(),$.focus()):!C.shiftKey&&document.activeElement===$&&(C.preventDefault(),F.focus())}}}var O=y();Ye("keydown",Ut,W);var Q=b(O);{var Z=C=>{var S=Yr(),F=f(S),$=h(F,2),J=f($),z=f(J),re=f(z),E=L(re,!0),ve=h(re,2);{var _e=V=>{var H=Jr(),Me=L(H,!0);K(()=>D(Me,a())),u(V,H)};j(ve,V=>{a()&&V(_e)})}v(z);var we=h(z,2),Re=f(we);rt(Re,{class:"h-4 w-4"}),v(we),v(J);var ke=h(J,2),ne=f(ke);xt(ne,()=>e.children),v(ke);var He=h(ke,2);{var lt=V=>{var H=Xr(),Me=f(H);xt(Me,()=>e.footer),v(H),u(V,H)};j(He,V=>{e.footer&&V(lt)})}v($),yt($,V=>c(o,V),()=>t(o)),v(S),K(()=>{de($,"aria-labelledby",r),ot($,1,`relative z-10 flex max-h-[90vh] w-full flex-col overflow-hidden rounded-xl border shadow-2xl ${l[n()]??""}`),de(re,"id",r),D(E,e.title)}),T("click",F,function(...V){var H;(H=e.onClose)==null||H.apply(this,V)}),T("click",we,function(...V){var H;(H=e.onClose)==null||H.apply(this,V)}),u(C,S)};j(Q,C=>{e.open&&C(Z)})}u(s,O),nt()}at(["click"]);var ea=N('<button type="button" class="fixed inset-0 z-40 lg:hidden" style="background: var(--bg-overlay);" aria-label="Close navigation"></button>'),ta=N('<span class="font-mono text-sm font-bold tracking-widest uppercase" style="color: var(--text-primary);">FLARON</span>'),ra=N('<div class="mb-1 px-2.5 text-[11px] font-semibold uppercase tracking-wider" style="color: var(--text-muted);"> </div>'),aa=N('<span class="truncate"> </span>'),sa=N('<li><a class="flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm font-medium transition-colors hover:bg-[var(--bg-hover)]"><!> <!></a></li>'),na=N('<div class="mb-4"><!> <ul class="space-y-0.5"></ul></div>'),oa=N('<span class="font-mono font-medium" style="color: var(--text-primary);"> </span> <span style="color: var(--text-muted);">·</span>',1),la=N('<button type="button" class="inline-flex items-center justify-center gap-1 rounded-md px-2 py-1 text-xs font-medium transition-colors"><!> <span> </span></button>'),ia=N('<div role="menu" class="absolute right-0 top-full z-50 mt-2 w-64 overflow-hidden rounded-xl border" style="background: var(--bg-surface); border-color: var(--border-strong); box-shadow: var(--shadow-lg);"><div class="border-b px-3.5 py-3" style="border-color: var(--border);"><div class="truncate text-sm font-semibold" style="color: var(--text-primary);"> </div> <div class="mt-0.5 text-xs" style="color: var(--text-muted);"> </div></div> <div class="border-b px-3.5 py-2.5" style="border-color: var(--border);"><div class="mb-1.5 text-[11px] font-semibold uppercase tracking-wider" style="color: var(--text-muted);">Appearance</div> <div class="grid grid-cols-3 gap-1 rounded-lg p-1" style="background: var(--bg-raised);"></div></div> <div class="p-1.5"><button type="button" role="menuitem" class="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-xs font-medium transition-colors hover:bg-[var(--bg-hover)]" style="color: var(--text-primary);"><!> <span>Change Password</span></button> <button type="button" role="menuitem" class="flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-xs font-medium transition-colors hover:bg-[var(--danger-bg)]" style="color: var(--danger-text);"><!> <span>Sign Out</span></button></div></div>'),da=N('<div class="relative"><button type="button" class="inline-flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors hover:bg-[var(--bg-hover)]" style="background: var(--bg-raised); border-color: var(--border); color: var(--text-primary);" aria-haspopup="menu"><!> <span class="max-w-[120px] truncate"> </span> <span class="hidden rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase sm:inline" style="background: var(--accent-muted); color: var(--accent-text);"> </span> <!></button> <!></div>'),ca=N('<div class="px-4 py-8 text-center text-xs" style="color: var(--text-muted);">No matching pages, sites, or actions.</div>'),ua=N('<button type="button" class="flex w-full items-center justify-between gap-3 rounded-lg px-3 py-2 text-left text-xs transition-colors"><div class="min-w-0 flex-1"><div class="truncate font-medium"> </div> <div class="truncate text-[11px]" style="color: var(--text-muted);"> </div></div> <span class="flex shrink-0 items-center gap-1.5"><span class="rounded px-1.5 py-0.5 text-[10px]" style="background: var(--bg-raised); color: var(--text-muted);"> </span> <!></span></button>'),va=N('<div class="fixed inset-0 z-[520] flex items-start justify-center p-4 pt-[12vh]" style="background: var(--bg-overlay);" role="dialog" aria-modal="true" aria-label="Quick navigation" tabindex="-1"><div class="w-full max-w-lg overflow-hidden rounded-xl border" style="background: var(--bg-surface); border-color: var(--border-strong); box-shadow: var(--shadow-lg);"><div class="relative border-b px-3.5 py-2.5" style="border-color: var(--border);"><!> <input type="text" class="w-full bg-transparent py-1 pl-7 pr-8 text-sm focus:outline-none" style="color: var(--text-primary);" placeholder="Jump to a page, website, or action…"/> <button type="button" class="absolute right-3 top-1/2 -translate-y-1/2 rounded p-1 text-xs" style="color: var(--text-muted);" aria-label="Close quick jump"><!></button></div> <div class="max-h-80 overflow-y-auto p-1.5"><!></div></div></div>'),fa=N('<button type="button" class="btn btn-secondary">Cancel</button> <button type="submit" form="self-password-form" class="btn btn-primary"> </button>',1),ha=N('<div class="rounded-lg border px-3 py-2 text-xs" style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);" role="alert"> </div>'),pa=N('<form id="self-password-form" class="space-y-3.5"><!> <div><label class="label" for="pw-current">Current password</label> <input id="pw-current" type="password" class="input" autocomplete="current-password" required=""/></div> <div><label class="label" for="pw-new">New password</label> <input id="pw-new" type="password" class="input" autocomplete="new-password" minlength="12" required=""/> <p class="field-hint">At least 12 characters.</p></div> <div><label class="label" for="pw-confirm">Confirm new password</label> <input id="pw-confirm" type="password" class="input" autocomplete="new-password" minlength="12" required=""/></div></form>'),ma=N('<a class="skip-link" href="#main-content">Skip to content</a> <div class="flex min-h-screen" style="background: var(--bg-canvas);"><!> <aside style="background: var(--bg-surface); border-color: var(--border);" aria-label="Primary navigation"><div class="flex h-14 shrink-0 items-center justify-between border-b px-3.5" style="border-color: var(--border);"><a href="/" class="flex items-center gap-2.5 overflow-hidden"><img src="/logo.svg" alt="Flaron" class="h-7 w-7 shrink-0"/> <!></a> <button type="button" class="btn-ghost rounded p-1.5 lg:hidden" aria-label="Close navigation"><!></button></div> <nav class="flex-1 overflow-y-auto px-2 py-3"></nav> <div class="hidden shrink-0 border-t p-2 lg:flex lg:justify-end" style="border-color: var(--border);"><button type="button" class="btn-ghost rounded-md p-2"><!></button></div></aside> <div class="flex min-w-0 flex-1 flex-col"><header class="sticky top-0 z-30 flex h-14 shrink-0 items-center justify-between gap-3 border-b px-4 lg:px-6" style="background: var(--bg-surface); border-color: var(--border);"><div class="flex items-center gap-2.5"><button type="button" class="btn-ghost rounded-md p-1.5 lg:hidden" aria-label="Open navigation menu"><!></button> <a href="/nodes" class="hidden items-center gap-2 rounded-full border px-2.5 py-1 text-xs transition-colors hover:border-[var(--accent-text)] sm:inline-flex" style="background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);" title="Live cluster stream — click to view Edge Nodes"><span class="h-2 w-2 rounded-full"></span> <!> <span style="color: var(--text-muted);"> </span></a></div> <div class="flex items-center gap-2"><button type="button" class="inline-flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs transition-colors hover:bg-[var(--bg-hover)]" style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);" aria-label="Quick jump (Command K)"><!> <span class="hidden sm:inline">Jump to…</span> <kbd class="hidden rounded border px-1 py-0.5 font-mono text-[10px] sm:inline" style="border-color: var(--border-strong); background: var(--bg-surface);">⌘K</kbd></button> <!></div></header> <main id="main-content" class="flex-1 p-4 lg:p-6"><div class="mx-auto w-full max-w-[1440px]"><!></div></main></div></div> <!> <!>',1);function za(s,e){st(e,!0);const a=()=>hr($r,"$page",n),[n,o]=pr();let d=x(!1),r=x(!1),l=x(!1),W=x(null),O=x(!1),Q=x(""),Z=x(""),C=x(""),S=x(""),F=x(!1),$=x(!1),J=x(""),z=x(0),re=x(null),E=x($t([])),ve=x(!1);const _e=[{label:"Monitor",items:[{label:"Overview",href:"/",icon:Er,exact:!0},{label:"Traffic & Analytics",href:"/analytics",icon:kr},{label:"Security Center",href:"/security",icon:Rr,matchPrefixes:["/waf","/tor"]}]},{label:"Websites & Network",items:[{label:"Sites & Domains",href:"/domains",icon:zr},{label:"Backend Origins",href:"/origins",icon:Vr},{label:"DNS & Routing",href:"/dns",icon:jr,matchPrefixes:["/nameservers","/georouting","/sovereignty"]},{label:"TLS Certificates",href:"/certs",icon:mr},{label:"Identity & Access",href:"/halo",icon:Lr,adminOnly:!0}]},{label:"Build at the Edge",items:[{label:"Static Hosting (Nebula)",href:"/nebula",icon:Cr},{label:"Edge Rules & Functions",href:"/auroras",icon:Qr,matchPrefixes:["/flares"]},{label:"Storage & Media Cache",href:"/quasar",icon:Ar,matchPrefixes:["/comet"]}]},{label:"Cluster & Admin",items:[{label:"Edge Nodes",href:"/nodes",icon:Sr},{label:"Settings & Access",href:"/settings",icon:Gr,adminOnly:!0,matchPrefixes:["/users","/audit"]}]}];function we(i,p){return p.exact?i===p.href:p.href==="/"?i==="/":i===p.href||i.startsWith(p.href+"/")?!0:p.matchPrefixes?p.matchPrefixes.some(A=>i===A||i.startsWith(A+"/")):!1}let Re=ue(()=>_e.map(i=>({...i,items:i.items.filter(p=>!p.adminOnly||ie.isAdmin)})).filter(i=>i.items.length>0)),ke=ue(()=>{if(!ie.user)return"";if(ie.isAdmin)return"Admin · Full Cluster";const i=ie.user.allowed_domains??[];if(i.includes("*"))return"Operator · All domains";const p=i.length;return`Operator · ${p} ${p===1?"domain":"domains"}`}),ne=ue(()=>{const i=[];for(const m of t(Re))for(const U of m.items)i.push({id:`nav-${U.href}`,label:U.label,description:U.href,group:"Pages",action:()=>{c($,!1),gt(U.href)}});const p=[{label:"Shield Profiles",href:"/security/profiles"},{label:"Global Firewall (WAF)",href:"/waf",adminOnly:!0},{label:"Tor & Onion Services",href:"/tor"},{label:"Identity & Access (Halo)",href:"/halo",adminOnly:!0},{label:"DNS Failover Pools",href:"/dns/pools"},{label:"Nameserver Groups",href:"/nameservers"},{label:"Geo-Routing Policies",href:"/georouting",adminOnly:!0},{label:"Edge Sovereignty",href:"/sovereignty"},{label:"Edge Functions (Flares)",href:"/flares"},{label:"Object Storage (Quasar)",href:"/quasar"},{label:"Media Cache (Comet)",href:"/comet"},{label:"Static Hosting Deploy Keys",href:"/nebula/keys"},{label:"Users & API Keys",href:"/users",adminOnly:!0},{label:"Audit Log",href:"/audit",adminOnly:!0}];for(const m of p)m.adminOnly&&!ie.isAdmin||i.push({id:`sub-${m.href}`,label:m.label,description:m.href,group:"Pages",action:()=>{c($,!1),gt(m.href)}});for(const m of t(E))i.push({id:`dom-${m.domain}`,label:m.domain,description:m.redirect_to?`Redirect → ${m.redirect_to}`:m.origin?`Origin: ${m.origin}`:"Site configuration",group:"Sites & Domains",action:()=>{c($,!1),gt(`/domains/${encodeURIComponent(m.domain)}`)}});i.push({id:"act-change-pw",label:"Change My Password",description:"Update your account password",group:"Actions",action:()=>{c($,!1),c(O,!0)}},{id:"act-theme",label:`Cycle Color Theme (currently ${Xe.preference})`,description:"Switch between Dark, Light, and System themes",group:"Actions",action:()=>{Xe.cycle(),c($,!1)}});const A=t(J).trim().toLowerCase();return A?i.filter(m=>`${m.label} ${m.description} ${m.group}`.toLowerCase().includes(A)).slice(0,20):i.slice(0,18)});async function He(){var i;if(c(J,""),c(z,0),c($,!0),await vr(),(i=t(re))==null||i.focus(),!t(ve)){c(ve,!0);try{c(E,await Et.get("/api/v1/domains"),!0)}catch{}}}function lt(i){(i.metaKey||i.ctrlKey)&&i.key.toLowerCase()==="k"?(i.preventDefault(),t($)?c($,!1):He()):i.key==="Escape"&&(t($)&&c($,!1),t(l)&&c(l,!1))}function V(i){var p;i.key==="ArrowDown"?(i.preventDefault(),t(ne).length>0&&c(z,(t(z)+1)%t(ne).length)):i.key==="ArrowUp"?(i.preventDefault(),t(ne).length>0&&c(z,(t(z)-1+t(ne).length)%t(ne).length)):i.key==="Enter"?(i.preventDefault(),(p=t(ne)[t(z)])==null||p.action()):i.key==="Escape"&&(i.preventDefault(),i.stopPropagation(),c($,!1))}tt(()=>{t(J),c(z,0)}),tt(()=>{if(!t(l))return;const i=p=>{t(W)&&p.target instanceof Node&&!t(W).contains(p.target)&&c(l,!1)};return document.addEventListener("mousedown",i,!0),()=>document.removeEventListener("mousedown",i,!0)});async function H(){if(c(S,""),!t(Q)||!t(Z)){c(S,"Both current and new password are required.");return}if(t(Z).length<12){c(S,"New password must be at least 12 characters.");return}if(t(Z)!==t(C)){c(S,"New passwords do not match.");return}c(F,!0);try{await Et.put("/api/v1/me/password",{current_password:t(Q),new_password:t(Z)}),et.success("Password updated successfully."),c(O,!1),c(Q,""),c(Z,""),c(C,"")}catch(i){c(S,i instanceof br?i.message:"Failed to update password.",!0)}finally{c(F,!1)}}const Me=[{value:"light",label:"Light",icon:Hr},{value:"dark",label:"Dark",icon:Ir},{value:"system",label:"System",icon:Ur}];var _t=ma();Ye("keydown",Ut,lt);var it=h(b(_t),2),wt=f(it);{var jt=i=>{var p=ea();T("click",p,()=>c(r,!1)),u(i,p)};j(wt,i=>{t(r)&&i(jt)})}var Be=h(wt,2),dt=f(Be),ct=f(dt),Kt=h(f(ct),2);{var Ft=i=>{var p=ta();u(i,p)};j(Kt,i=>{t(d)||i(Ft)})}v(ct);var ut=h(ct,2),Vt=f(ut);rt(Vt,{class:"h-4 w-4"}),v(ut),v(dt);var vt=h(dt,2);Ae(vt,21,()=>t(Re),i=>i.label,(i,p)=>{var A=na(),m=f(A);{var U=I=>{var G=ra(),X=L(G,!0);K(()=>D(X,t(p).label)),u(I,G)};j(m,I=>{t(d)||I(U)})}var B=h(m,2);Ae(B,21,()=>t(p).items,I=>I.href,(I,G)=>{const X=ue(()=>we(a().url.pathname,t(G))),fe=ue(()=>t(G).icon);var oe=sa(),q=f(oe),g=f(q);qt(g,()=>t(fe),(ae,ee)=>{ee(ae,{class:"h-4 w-4 shrink-0"})});var Y=h(g,2);{var he=ae=>{var ee=aa(),pe=L(ee,!0);K(()=>D(pe,t(G).label)),u(ae,ee)};j(Y,ae=>{t(d)||ae(he)})}v(q),v(oe),K(()=>{de(q,"href",t(G).href),de(q,"aria-current",t(X)?"page":void 0),de(q,"title",t(d)?t(G).label:void 0),Je(q,t(X)?"background: var(--accent-muted); color: var(--accent-text);":"color: var(--text-secondary);")}),T("click",q,()=>c(r,!1)),u(I,oe)}),v(B),v(A),u(i,A)}),v(vt);var kt=h(vt,2),We=f(kt),Gt=f(We);{var Rt=i=>{Fr(i,{class:"h-4 w-4"})},Ht=i=>{Kr(i,{class:"h-4 w-4"})};j(Gt,i=>{t(d)?i(Rt):i(Ht,-1)})}v(We),v(kt),v(Be);var Mt=h(Be,2),ft=f(Mt),ht=f(ft),Ne=f(ht),Bt=f(Ne);Or(Bt,{class:"h-5 w-5"}),v(Ne);var Nt=h(Ne,2),Pt=f(Nt),Ct=h(Pt,2);{var Wt=i=>{var p=oa(),A=b(p),m=L(A,!0);$e(2),K(()=>D(m,xe.data.node_id)),u(i,p)};j(Ct,i=>{var p;(p=xe.data)!=null&&p.node_id&&i(Wt)})}var Qt=h(Ct,2),Zt=L(Qt,!0);v(Nt),v(ht);var St=h(ht,2),Qe=f(St),Jt=f(Qe);Ot(Jt,{class:"h-3.5 w-3.5"}),$e(4),v(Qe);var Xt=h(Qe,2);{var Yt=i=>{var p=da(),A=f(p),m=f(A);Wr(m,{class:"h-3.5 w-3.5",style:"color: var(--text-muted);"});var U=h(m,2),B=L(U,!0),I=h(U,2),G=L(I,!0),X=h(I,2);{let q=ue(()=>t(l)?"rotate-180":"");Mr(X,{get class(){return`h-3.5 w-3.5 transition-transform ${t(q)??""}`},style:"color: var(--text-muted);"})}v(A);var fe=h(A,2);{var oe=q=>{var g=ia(),Y=f(g),he=f(Y),ae=L(he,!0),ee=h(he,2),pe=L(ee,!0);v(Y);var le=h(Y,2),me=h(f(le),2);Ae(me,21,()=>Me,ge=>ge.value,(ge,ye)=>{const mt=ue(()=>t(ye).icon),bt=ue(()=>Xe.preference===t(ye).value);var se=la(),Se=f(se);qt(Se,()=>t(mt),(nr,or)=>{or(nr,{class:"h-3 w-3"})});var ar=h(Se,2),sr=L(ar,!0);v(se),K(()=>{Je(se,t(bt)?"background: var(--bg-surface); color: var(--text-primary); box-shadow: var(--shadow-sm);":"color: var(--text-muted);"),D(sr,t(ye).label)}),T("click",se,()=>Xe.set(t(ye).value)),u(ge,se)}),v(me),v(le);var Pe=h(le,2),be=f(Pe),pt=f(be);Dr(pt,{class:"h-3.5 w-3.5",style:"color: var(--text-muted);"}),$e(2),v(be);var Ce=h(be,2),Ze=f(Ce);qr(Ze,{class:"h-3.5 w-3.5"}),$e(2),v(Ce),v(Pe),v(g),K(()=>{D(ae,ie.user.username),D(pe,t(ke))}),T("click",be,()=>{c(l,!1),c(O,!0)}),T("click",Ce,()=>{c(l,!1),ie.logout()}),u(q,g)};j(fe,q=>{t(l)&&q(oe)})}v(p),yt(p,q=>c(W,q),()=>t(W)),K(()=>{de(A,"aria-expanded",t(l)),D(B,ie.user.username),D(G,ie.isAdmin?"admin":"operator")}),T("click",A,()=>c(l,!t(l))),u(i,p)};j(Xt,i=>{ie.user&&i(Yt)})}v(St),v(ft);var At=h(ft,2),zt=f(At),er=f(zt);xt(er,()=>e.children),v(zt),v(At),v(Mt),v(it);var Tt=h(it,2);{var tr=i=>{var p=va(),A=f(p),m=f(A),U=f(m);Ot(U,{class:"pointer-events-none absolute left-4 top-1/2 h-4 w-4 -translate-y-1/2",style:"color: var(--text-muted);"});var B=h(U,2);ze(B),yt(B,g=>c(re,g),()=>t(re));var I=h(B,2),G=f(I);rt(G,{class:"h-4 w-4"}),v(I),v(m);var X=h(m,2),fe=f(X);{var oe=g=>{var Y=ca();u(g,Y)},q=g=>{var Y=y(),he=b(Y);Ae(he,19,()=>t(ne),(ae,ee)=>`${ae.id}-${ee}`,(ae,ee,pe)=>{var le=ua(),me=f(le),Pe=f(me),be=L(Pe,!0),pt=h(Pe,2),Ce=L(pt,!0);v(me);var Ze=h(me,2),ge=f(Ze),ye=L(ge,!0),mt=h(ge,2);{var bt=se=>{wr(se,{class:"h-3.5 w-3.5",style:"color: var(--accent-text);"})};j(mt,se=>{t(pe)===t(z)&&se(bt)})}v(Ze),v(le),K(()=>{Je(le,`background: ${t(pe)===t(z)?"var(--bg-hover)":"transparent"}; color: var(--text-primary);`),D(be,t(ee).label),D(Ce,t(ee).description),D(ye,t(ee).group)}),Ye("mouseenter",le,()=>c(z,t(pe),!0)),T("click",le,function(...se){var Se;(Se=t(ee).action)==null||Se.apply(this,se)}),u(ae,le)}),u(g,Y)};j(fe,g=>{t(ne).length===0?g(oe):g(q,-1)})}v(X),v(A),v(p),T("click",p,g=>{g.target===g.currentTarget&&c($,!1)}),T("keydown",p,g=>{g.key==="Escape"&&(g.stopPropagation(),c($,!1))}),T("keydown",B,V),Te(B,()=>t(J),g=>c(J,g)),T("click",I,()=>c($,!1)),u(i,p)};j(Tt,i=>{t($)&&i(tr)})}var rr=h(Tt,2);It(rr,{get open(){return t(O)},title:"Change Password",subtitle:"Update your account password. Minimum 12 characters.",size:"sm",onClose:()=>c(O,!1),footer:p=>{var A=fa(),m=b(A),U=h(m,2),B=L(U,!0);K(()=>{U.disabled=t(F),D(B,t(F)?"Updating…":"Update password")}),T("click",m,()=>c(O,!1)),u(p,A)},children:(p,A)=>{var m=pa(),U=f(m);{var B=g=>{var Y=ha(),he=L(Y,!0);K(()=>D(he,t(S))),u(g,Y)};j(U,g=>{t(S)&&g(B)})}var I=h(U,2),G=h(f(I),2);ze(G),v(I);var X=h(I,2),fe=h(f(X),2);ze(fe),$e(2),v(X);var oe=h(X,2),q=h(f(oe),2);ze(q),v(oe),v(m),Ye("submit",m,g=>{g.preventDefault(),H()}),Te(G,()=>t(Q),g=>c(Q,g)),Te(fe,()=>t(Z),g=>c(Z,g)),Te(q,()=>t(C),g=>c(C,g)),u(p,m)},$$slots:{footer:!0,default:!0}}),K(()=>{var i;ot(Be,1,`fixed inset-y-0 left-0 z-50 flex flex-col border-r transition-all duration-150 lg:static lg:translate-x-0 ${t(r)?"translate-x-0":"-translate-x-full"} ${t(d)?"w-16":"w-60"}`),de(We,"aria-label",t(d)?"Expand sidebar":"Collapse sidebar"),de(Ne,"aria-expanded",t(r)),Je(Pt,`background: ${xe.isStale||!xe.connected?"var(--warning-text)":((i=xe.data)==null?void 0:i.health_status)==="healthy"?"var(--success-text)":"var(--warning-text)"};`),D(Zt,xe.freshnessLabel)}),T("click",ut,()=>c(r,!1)),T("click",We,()=>c(d,!t(d))),T("click",Ne,()=>c(r,!t(r))),T("click",Qe,He),u(s,_t),nt(),o()}at(["click","keydown"]);var Ue,Ie,je,Ke,Fe,Ve,Ge;class ba{constructor(){te(this,Ue,x(!1));te(this,Ie,x("Confirm"));te(this,je,x("Are you sure?"));te(this,Ke,x("Confirm"));te(this,Fe,x("Cancel"));te(this,Ve,x(!1));te(this,Ge,x(""));ce(this,"resolver",null)}get open(){return t(P(this,Ue))}set open(e){c(P(this,Ue),e,!0)}get title(){return t(P(this,Ie))}set title(e){c(P(this,Ie),e,!0)}get message(){return t(P(this,je))}set message(e){c(P(this,je),e,!0)}get confirmLabel(){return t(P(this,Ke))}set confirmLabel(e){c(P(this,Ke),e,!0)}get cancelLabel(){return t(P(this,Fe))}set cancelLabel(e){c(P(this,Fe),e,!0)}get danger(){return t(P(this,Ve))}set danger(e){c(P(this,Ve),e,!0)}get requireText(){return t(P(this,Ge))}set requireText(e){c(P(this,Ge),e,!0)}ask(e){return this.title=e.title,this.message=e.message,this.confirmLabel=e.confirmLabel??"Confirm",this.cancelLabel=e.cancelLabel??"Cancel",this.danger=e.danger??!1,this.requireText=e.requireText??"",this.open=!0,new Promise(a=>{this.resolver=a})}accept(){var e;this.open=!1,(e=this.resolver)==null||e.call(this,!0),this.resolver=null}cancel(){var e;this.open=!1,(e=this.resolver)==null||e.call(this,!1),this.resolver=null}}Ue=new WeakMap,Ie=new WeakMap,je=new WeakMap,Ke=new WeakMap,Fe=new WeakMap,Ve=new WeakMap,Ge=new WeakMap;const R=new ba;var ga=N('<button type="button" class="btn btn-secondary"> </button> <button type="button"> </button>',1),ya=N('<div class="mt-4"><label class="label" for="confirm-require-input">Type <code class="font-mono font-semibold"> </code> to confirm</label> <input id="confirm-require-input" type="text" class="input font-mono" autocomplete="off"/></div>'),xa=N('<p class="text-sm leading-relaxed" style="color: var(--text-secondary);"> </p> <!>',1);function Ta(s,e){st(e,!0);let a=x("");tt(()=>{R.open||c(a,"")});let n=ue(()=>!R.requireText||t(a).trim()===R.requireText.trim());It(s,{get open(){return R.open},get title(){return R.title},size:"sm",onClose:()=>R.cancel(),footer:d=>{var r=ga(),l=b(r),W=L(l,!0),O=h(l,2),Q=L(O,!0);K(()=>{D(W,R.cancelLabel),ot(O,1,`btn ${R.danger?"btn-danger":"btn-primary"}`),O.disabled=!t(n),D(Q,R.confirmLabel)}),T("click",l,()=>R.cancel()),T("click",O,()=>R.accept()),u(d,r)},children:(d,r)=>{var l=xa(),W=b(l),O=L(W,!0),Q=h(W,2);{var Z=C=>{var S=ya(),F=f(S),$=h(f(F)),J=L($,!0);$e(),v(F);var z=h(F,2);ze(z),v(S),K(()=>{D(J,R.requireText),de(z,"placeholder",R.requireText)}),Te(z,()=>t(a),re=>c(a,re)),u(C,S)};j(Q,C=>{R.requireText&&C(Z)})}K(()=>D(O,R.message)),u(d,l)},$$slots:{footer:!0,default:!0}}),nt()}at(["click"]);var $a=N('<button type="button" class="btn btn-sm btn-secondary shrink-0"> </button>'),_a=N('<div style="background: var(--bg-surface); border-color: var(--border-strong); color: var(--text-primary);"><span class="mt-0.5 shrink-0"><!></span> <div class="min-w-0 flex-1 text-sm leading-snug"> </div> <!> <button type="button" class="btn-ghost rounded p-1" aria-label="Dismiss notification"><!></button></div>'),wa=N('<div class="pointer-events-none fixed bottom-4 left-1/2 z-[600] flex w-full max-w-md -translate-x-1/2 flex-col gap-2 px-4" role="region" aria-label="Notifications" aria-live="polite" aria-atomic="false"></div>');function La(s,e){st(e,!1);const a={success:"border-l-4 border-l-green-500",error:"border-l-4 border-l-red-500",warning:"border-l-4 border-l-amber-500",info:"border-l-4 border-l-blue-500"};gr();var n=wa();Ae(n,5,()=>et.items,o=>o.id,(o,d)=>{var r=_a(),l=f(r),W=f(l);{var O=E=>{Pr(E,{class:"h-4 w-4",style:"color: var(--success-text);"})},Q=E=>{Nr(E,{class:"h-4 w-4",style:"color: var(--danger-text);"})},Z=E=>{Br(E,{class:"h-4 w-4",style:"color: var(--warning-text);"})},C=E=>{Tr(E,{class:"h-4 w-4",style:"color: var(--accent-text);"})};j(W,E=>{t(d).variant==="success"?E(O):t(d).variant==="error"?E(Q,1):t(d).variant==="warning"?E(Z,2):E(C,-1)})}v(l);var S=h(l,2),F=L(S,!0),$=h(S,2);{var J=E=>{var ve=$a(),_e=L(ve,!0);K(()=>D(_e,t(d).actionLabel)),T("click",ve,()=>et.runAction(t(d).id)),u(E,ve)};j($,E=>{t(d).actionLabel&&E(J)})}var z=h($,2),re=f(z);rt(re,{class:"h-3.5 w-3.5"}),v(z),v(r),K(()=>{ot(r,1,`pointer-events-auto flex items-start gap-2.5 rounded-lg border px-3.5 py-3 shadow-lg ${a[t(d).variant]??""}`),de(r,"role",t(d).variant==="error"?"alert":"status"),D(F,t(d).message)}),T("click",z,()=>et.dismiss(t(d).id)),u(o,r)}),v(n),u(s,n),nt()}at(["click"]);export{wr as A,Cr as C,Ar as D,zr as G,Tr as I,Lr as K,qr as L,It as M,jr as N,Vr as S,Br as T,rt as X,Qr as Z,Sr as a,Rr as b,R as c,Ot as d,Gr as e,xt as f,Pr as g,Ta as h,La as i,za as j,Mr as k,kr as l,Ur as m,Hr as n,Ir as o,$r as p,Dr as q,xe as s,et as t};
