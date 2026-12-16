var kt=Object.defineProperty;var at=r=>{throw TypeError(r)};var Ct=(r,e,a)=>e in r?kt(r,e,{enumerable:!0,configurable:!0,writable:!0,value:a}):r[e]=a;var te=(r,e,a)=>Ct(r,typeof e!="symbol"?e+"":e,a),zt=(r,e,a)=>e.has(r)||at("Cannot "+a);var _=(r,e,a)=>(zt(r,e,"read from private field"),a?a.call(r):e.get(r)),R=(r,e,a)=>e.has(r)?at("Cannot add the same private member more than once"):e instanceof WeakSet?e.add(r):e.set(r,a);import"./JXoJ1L-X.js";import{E as Pt,S as St,g as M,m as l,n as p,h as nt,y as m,f as v,a as d,e as Ee,p as Ue,a2 as ot,l as lt,b as Oe,aK as Tt,k as f,s as h,o as S,u,t as V,d as T,j as U,c as k,w as Ae,r as He}from"./DW4ryjys.js";import{B as At,l as $,s as b,p as rt,i as O,b as Lt,a as Dt}from"./Dio_QgIi.js";import{I as g,l as y,j as J,s as Ve,e as Be,k as st,t as de,a as $e,r as Le,b as De,L as qt,g as Et,A as Ut,u as Ot}from"./DNYoWCWx.js";import{b as Vt,c as It}from"./CHTWoWVy.js";import{s as jt}from"./BMAAaGT6.js";function Re(r,e,...a){var s=new At(r);Pt(()=>{const n=e()??null;s.ensure(n,n&&(i=>n(i,...a)))},St)}const Kt=()=>{const r=jt;return{page:{subscribe:r.page.subscribe},navigating:{subscribe:r.navigating.subscribe},updated:r.updated}},Ft={subscribe(r){return Kt().page.subscribe(r)}};var be,ge,ye,xe;class Gt{constructor(){R(this,be,M(null));R(this,ge,M(!1));R(this,ye,M(0));R(this,xe,M(nt(Date.now())));te(this,"es",null);te(this,"retryTimer",null);te(this,"tickTimer",null);te(this,"retryDelayMs",1500);te(this,"refCount",0)}get data(){return l(_(this,be))}set data(e){p(_(this,be),e,!0)}get connected(){return l(_(this,ge))}set connected(e){p(_(this,ge),e,!0)}get lastUpdateMs(){return l(_(this,ye))}set lastUpdateMs(e){p(_(this,ye),e,!0)}get nowMs(){return l(_(this,xe))}set nowMs(e){p(_(this,xe),e,!0)}get secondsAgo(){return this.lastUpdateMs?Math.max(0,Math.floor((this.nowMs-this.lastUpdateMs)/1e3)):0}get isStale(){return this.lastUpdateMs>0&&this.secondsAgo>20}get freshnessLabel(){if(!this.lastUpdateMs)return this.connected?"Connecting…":"Offline";const e=this.secondsAgo;return e<8?"Live":e<60?`Updated ${e}s ago`:`Stale (${Math.floor(e/60)}m ago)`}connect(){this.refCount++,!this.es&&(this.tickTimer||(this.tickTimer=setInterval(()=>{this.nowMs=Date.now()},1e3)),this.openStream())}disconnect(){this.refCount=Math.max(0,this.refCount-1),!(this.refCount>0)&&this.teardown()}openStream(){this.retryTimer&&(clearTimeout(this.retryTimer),this.retryTimer=null),this.es&&(this.es.close(),this.es=null);const e=new EventSource("/sse/cluster");this.es=e,e.onopen=()=>{this.connected=!0,this.retryDelayMs=1500};const a=s=>{try{const n=JSON.parse(s);this.data=n,this.lastUpdateMs=Date.now(),this.nowMs=this.lastUpdateMs,this.connected=!0}catch{}};e.addEventListener("cluster",s=>{a(s.data)}),e.onmessage=s=>{a(s.data)},e.onerror=()=>{if(this.connected=!1,e.close(),this.es===e&&(this.es=null),this.refCount>0){const s=this.retryDelayMs;this.retryDelayMs=Math.min(3e4,Math.round(this.retryDelayMs*1.8)),this.retryTimer=setTimeout(()=>this.openStream(),s)}}}teardown(){this.retryTimer&&(clearTimeout(this.retryTimer),this.retryTimer=null),this.tickTimer&&(clearInterval(this.tickTimer),this.tickTimer=null),this.es&&(this.es.close(),this.es=null),this.connected=!1}}be=new WeakMap,ge=new WeakMap,ye=new WeakMap,xe=new WeakMap;const ue=new Gt;function Ht(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["path",{d:"M3 3v16a2 2 0 0 0 2 2h16"}],["path",{d:"M18 17V9"}],["path",{d:"M13 17V5"}],["path",{d:"M8 17v-3"}]];g(r,b({name:"chart-column"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function Bt(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["circle",{cx:"12",cy:"12",r:"10"}],["line",{x1:"12",x2:"12",y1:"8",y2:"12"}],["line",{x1:"12",x2:"12.01",y1:"16",y2:"16"}]];g(r,b({name:"circle-alert"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function Rt(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["circle",{cx:"12",cy:"12",r:"10"}],["path",{d:"m9 12 2 2 4-4"}]];g(r,b({name:"circle-check"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function Wt(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["path",{d:"M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z"}]];g(r,b({name:"cloud"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function Zt(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["path",{d:"m18 16 4-4-4-4"}],["path",{d:"m6 8-4 4 4 4"}],["path",{d:"m14.5 4-5 16"}]];g(r,b({name:"code-xml"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function Jt(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["path",{d:"m16.24 7.76-1.804 5.411a2 2 0 0 1-1.265 1.265L7.76 16.24l1.804-5.411a2 2 0 0 1 1.265-1.265z"}],["circle",{cx:"12",cy:"12",r:"10"}]];g(r,b({name:"compass"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function Qt(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["rect",{width:"16",height:"16",x:"4",y:"4",rx:"2"}],["rect",{width:"6",height:"6",x:"9",y:"9",rx:"1"}],["path",{d:"M15 2v2"}],["path",{d:"M15 20v2"}],["path",{d:"M2 15h2"}],["path",{d:"M2 9h2"}],["path",{d:"M20 15h2"}],["path",{d:"M20 9h2"}],["path",{d:"M9 2v2"}],["path",{d:"M9 20v2"}]];g(r,b({name:"cpu"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function Xt(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["ellipse",{cx:"12",cy:"5",rx:"9",ry:"3"}],["path",{d:"M3 5V19A9 3 0 0 0 21 19V5"}],["path",{d:"M3 12A9 3 0 0 0 21 12"}]];g(r,b({name:"database"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function Yt(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["circle",{cx:"12",cy:"12",r:"10"}],["path",{d:"M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"}],["path",{d:"M2 12h20"}]];g(r,b({name:"globe"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function ea(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["circle",{cx:"12",cy:"12",r:"10"}],["path",{d:"M12 16v-4"}],["path",{d:"M12 8h.01"}]];g(r,b({name:"info"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function ta(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["path",{d:"M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"}],["circle",{cx:"16.5",cy:"7.5",r:".5",fill:"currentColor"}]];g(r,b({name:"key-round"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function aa(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["path",{d:"m15.5 7.5 2.3 2.3a1 1 0 0 0 1.4 0l2.1-2.1a1 1 0 0 0 0-1.4L19 4"}],["path",{d:"m21 2-9.6 9.6"}],["circle",{cx:"7.5",cy:"15.5",r:"5.5"}]];g(r,b({name:"key"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function ra(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["rect",{width:"7",height:"9",x:"3",y:"3",rx:"1"}],["rect",{width:"7",height:"5",x:"14",y:"3",rx:"1"}],["rect",{width:"7",height:"9",x:"14",y:"12",rx:"1"}],["rect",{width:"7",height:"5",x:"3",y:"16",rx:"1"}]];g(r,b({name:"layout-dashboard"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function sa(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["path",{d:"M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"}],["polyline",{points:"16 17 21 12 16 7"}],["line",{x1:"21",x2:"9",y1:"12",y2:"12"}]];g(r,b({name:"log-out"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function na(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["line",{x1:"4",x2:"20",y1:"12",y2:"12"}],["line",{x1:"4",x2:"20",y1:"6",y2:"6"}],["line",{x1:"4",x2:"20",y1:"18",y2:"18"}]];g(r,b({name:"menu"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function oa(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["rect",{width:"20",height:"14",x:"2",y:"3",rx:"2"}],["line",{x1:"8",x2:"16",y1:"21",y2:"21"}],["line",{x1:"12",x2:"12",y1:"17",y2:"21"}]];g(r,b({name:"monitor"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function la(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["path",{d:"M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"}]];g(r,b({name:"moon"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function ia(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["rect",{x:"16",y:"16",width:"6",height:"6",rx:"1"}],["rect",{x:"2",y:"16",width:"6",height:"6",rx:"1"}],["rect",{x:"9",y:"2",width:"6",height:"6",rx:"1"}],["path",{d:"M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3"}],["path",{d:"M12 12V8"}]];g(r,b({name:"network"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function ca(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["rect",{width:"18",height:"18",x:"3",y:"3",rx:"2"}],["path",{d:"M9 3v18"}],["path",{d:"m16 15-3-3 3-3"}]];g(r,b({name:"panel-left-close"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function da(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["rect",{width:"18",height:"18",x:"3",y:"3",rx:"2"}],["path",{d:"M9 3v18"}],["path",{d:"m14 9 3 3-3 3"}]];g(r,b({name:"panel-left-open"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function ua(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["path",{d:"M15 12h-5"}],["path",{d:"M15 8h-5"}],["path",{d:"M19 17V5a2 2 0 0 0-2-2H4"}],["path",{d:"M8 21h12a2 2 0 0 0 2-2v-1a1 1 0 0 0-1-1H11a1 1 0 0 0-1 1v1a2 2 0 1 1-4 0V5a2 2 0 1 0-4 0v2a1 1 0 0 0 1 1h3"}]];g(r,b({name:"scroll-text"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function ha(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["rect",{width:"20",height:"8",x:"2",y:"2",rx:"2",ry:"2"}],["rect",{width:"20",height:"8",x:"2",y:"14",rx:"2",ry:"2"}],["line",{x1:"6",x2:"6.01",y1:"6",y2:"6"}],["line",{x1:"6",x2:"6.01",y1:"18",y2:"18"}]];g(r,b({name:"server"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function va(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["path",{d:"M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"}],["circle",{cx:"12",cy:"12",r:"3"}]];g(r,b({name:"settings"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function fa(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["path",{d:"M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"}],["path",{d:"M12 8v4"}],["path",{d:"M12 16h.01"}]];g(r,b({name:"shield-alert"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function pa(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["path",{d:"M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"}],["path",{d:"m9 12 2 2 4-4"}]];g(r,b({name:"shield-check"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function ma(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["circle",{cx:"12",cy:"12",r:"4"}],["path",{d:"M12 2v2"}],["path",{d:"M12 20v2"}],["path",{d:"m4.93 4.93 1.41 1.41"}],["path",{d:"m17.66 17.66 1.41 1.41"}],["path",{d:"M2 12h2"}],["path",{d:"M20 12h2"}],["path",{d:"m6.34 17.66-1.41 1.41"}],["path",{d:"m19.07 4.93-1.41 1.41"}]];g(r,b({name:"sun"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function $a(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["path",{d:"m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"}],["path",{d:"M12 9v4"}],["path",{d:"M12 17h.01"}]];g(r,b({name:"triangle-alert"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function ba(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["path",{d:"M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"}],["circle",{cx:"9",cy:"7",r:"4"}],["path",{d:"M22 21v-2a4 4 0 0 0-3-3.87"}],["path",{d:"M16 3.13a4 4 0 0 1 0 7.75"}]];g(r,b({name:"users"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function ga(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["circle",{cx:"12",cy:"4.5",r:"2.5"}],["path",{d:"m10.2 6.3-3.9 3.9"}],["circle",{cx:"4.5",cy:"12",r:"2.5"}],["path",{d:"M7 12h10"}],["circle",{cx:"19.5",cy:"12",r:"2.5"}],["path",{d:"m13.8 17.7 3.9-3.9"}],["circle",{cx:"12",cy:"19.5",r:"2.5"}]];g(r,b({name:"waypoints"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function We(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["path",{d:"M18 6 6 18"}],["path",{d:"m6 6 12 12"}]];g(r,b({name:"x"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}function ya(r,e){const a=$(e,["children","$$slots","$$events","$$legacy"]);/**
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
 */const s=[["path",{d:"M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"}]];g(r,b({name:"zap"},()=>a,{get iconNode(){return s},children:(n,i)=>{var t=m(),o=v(t);y(o,e,"default",{}),d(n,t)},$$slots:{default:!0}}))}var _e;class xa{constructor(){R(this,_e,M(nt([])));te(this,"nextId",0);te(this,"timers",new Map)}get items(){return l(_(this,_e))}set items(e){p(_(this,_e),e,!0)}add(e,a,s){const n=++this.nextId,i=(s==null?void 0:s.timeoutMs)??(e==="error"?7e3:4e3),t={id:n,variant:e,message:a,actionLabel:s==null?void 0:s.actionLabel,onAction:s==null?void 0:s.onAction,timeoutMs:i};if(this.items=[...this.items.slice(-4),t],i>0){const o=setTimeout(()=>this.dismiss(n),i);this.timers.set(n,o)}return n}success(e){return this.add("success",e)}error(e){return this.add("error",e)}warning(e){return this.add("warning",e)}info(e){return this.add("info",e)}runAction(e){const a=this.items.find(s=>s.id===e);if(a!=null&&a.onAction)try{a.onAction()}catch(s){console.error("Toast action failed:",s)}this.dismiss(e)}dismiss(e){const a=this.timers.get(e);a&&(clearTimeout(a),this.timers.delete(e)),this.items=this.items.filter(s=>s.id!==e)}}_e=new WeakMap;const qe=new xa;var _a=k('<p class="mt-0.5 text-xs" style="color: var(--text-muted);"> </p>'),wa=k('<div class="flex items-center justify-end gap-2 border-t px-5 py-3.5" style="border-color: var(--border); background: var(--bg-raised);"><!></div>'),Ma=k('<div class="fixed inset-0 z-[500] flex items-center justify-center p-4" style="background: var(--bg-overlay);"><button type="button" class="fixed inset-0 cursor-default" aria-label="Close dialog" tabindex="-1"></button> <div role="dialog" aria-modal="true" tabindex="-1" style="background: var(--bg-surface); border-color: var(--border-strong);"><div class="flex items-start justify-between gap-4 border-b px-5 py-4" style="border-color: var(--border);"><div><h2 class="text-base font-semibold" style="color: var(--text-primary);"> </h2> <!></div> <button type="button" class="btn-ghost rounded-md p-1.5" aria-label="Close dialog"><!></button></div> <div class="flex-1 overflow-y-auto px-5 py-4"><!></div> <!></div></div>');function it(r,e){Ue(e,!0);let a=rt(e,"subtitle",3,""),s=rt(e,"size",3,"md"),n=M(null),i=null;const t=`modal-title-${Math.random().toString(36).slice(2,9)}`,o={sm:"max-w-md",md:"max-w-lg",lg:"max-w-2xl",xl:"max-w-4xl"};ot(()=>{if(!e.open)return;i=document.activeElement instanceof HTMLElement?document.activeElement:null;const w=requestAnimationFrame(()=>{if(!l(n))return;(l(n).querySelector('button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])')??l(n)).focus()});return()=>{cancelAnimationFrame(w),i==null||i.focus()}});function I(w){if(e.open){if(w.key==="Escape"){w.preventDefault(),e.onClose();return}if(w.key==="Tab"&&l(n)){const z=Array.from(l(n).querySelectorAll('button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'));if(z.length===0)return;const G=z[0],L=z[z.length-1];w.shiftKey&&document.activeElement===G?(w.preventDefault(),L.focus()):!w.shiftKey&&document.activeElement===L&&(w.preventDefault(),G.focus())}}}var C=m();lt("keydown",Tt,I);var W=v(C);{var F=w=>{var z=Ma(),G=f(z),L=h(G,2),Y=f(L),j=f(Y),Z=f(j),N=S(Z,!0),le=h(Z,2);{var ae=P=>{var D=_a(),re=S(D,!0);V(()=>T(re,a())),d(P,D)};O(le,P=>{a()&&P(ae)})}u(j);var ie=h(j,2),he=f(ie);We(he,{class:"h-4 w-4"}),u(ie),u(Y);var ve=h(Y,2),Ie=f(ve);Re(Ie,()=>e.children),u(ve);var fe=h(ve,2);{var je=P=>{var D=wa(),re=f(D);Re(re,()=>e.footer),u(D),d(P,D)};O(fe,P=>{e.footer&&P(je)})}u(L),Vt(L,P=>p(n,P),()=>l(n)),u(z),V(()=>{J(L,"aria-labelledby",t),Ve(L,1,`relative z-10 flex max-h-[90vh] w-full flex-col overflow-hidden rounded-xl border shadow-2xl ${o[s()]??""}`),J(Z,"id",t),T(N,e.title)}),U("click",G,function(...P){var D;(D=e.onClose)==null||D.apply(this,P)}),U("click",ie,function(...P){var D;(D=e.onClose)==null||D.apply(this,P)}),d(w,z)};O(W,w=>{e.open&&w(F)})}d(r,C),Oe()}Ee(["click"]);var Na=k('<button type="button" class="fixed inset-0 z-40 lg:hidden" style="background: var(--bg-overlay);" aria-label="Close navigation"></button>'),ka=k('<span class="font-mono text-sm font-bold tracking-widest uppercase" style="color: var(--text-primary);">FLARON</span>'),Ca=k('<div class="mb-1 px-2.5 text-[11px] font-semibold uppercase tracking-wider" style="color: var(--text-muted);"> </div>'),za=k('<span class="truncate"> </span>'),Pa=k('<li><a class="flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm font-medium transition-colors"><!> <!></a></li>'),Sa=k('<div class="mb-4"><!> <ul class="space-y-0.5"></ul></div>'),Ta=k('<span class="font-mono font-medium" style="color: var(--text-primary);"> </span> <span style="color: var(--text-muted);">·</span>',1),Aa=k('<div class="hidden items-center gap-2 rounded-lg border px-2.5 py-1 text-xs md:flex" style="background: var(--bg-raised); border-color: var(--border);"><span class="font-medium" style="color: var(--text-primary);"> </span> <span class="rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase" style="background: var(--accent-muted); color: var(--accent-text);"> </span></div> <button type="button" class="btn btn-sm btn-ghost" title="Change password" aria-label="Change password"><!></button> <button type="button" class="btn btn-sm btn-secondary"><!> <span class="hidden sm:inline">Sign out</span></button>',1),La=k('<button type="button" class="btn btn-secondary">Cancel</button> <button type="submit" form="self-password-form" class="btn btn-primary"> </button>',1),Da=k('<div class="rounded-lg border px-3 py-2 text-xs" style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);" role="alert"> </div>'),qa=k('<form id="self-password-form" class="space-y-3.5"><!> <div><label class="label" for="pw-current">Current password</label> <input id="pw-current" type="password" class="input" autocomplete="current-password" required=""/></div> <div><label class="label" for="pw-new">New password</label> <input id="pw-new" type="password" class="input" autocomplete="new-password" minlength="8" required=""/></div> <div><label class="label" for="pw-confirm">Confirm new password</label> <input id="pw-confirm" type="password" class="input" autocomplete="new-password" minlength="8" required=""/></div></form>'),Ea=k('<a class="skip-link" href="#main-content">Skip to content</a> <div class="flex min-h-screen" style="background: var(--bg-canvas);"><!> <aside style="background: var(--bg-surface); border-color: var(--border);" aria-label="Primary navigation"><div class="flex h-14 shrink-0 items-center justify-between border-b px-3.5" style="border-color: var(--border);"><a href="/" class="flex items-center gap-2.5 overflow-hidden"><img src="/logo.svg" alt="Flaron" class="h-7 w-7 shrink-0"/> <!></a> <button type="button" class="btn-ghost rounded p-1.5 lg:hidden" aria-label="Close navigation"><!></button></div> <nav class="flex-1 overflow-y-auto px-2 py-3"></nav> <div class="hidden shrink-0 border-t p-2 lg:flex lg:justify-end" style="border-color: var(--border);"><button type="button" class="btn-ghost rounded-md p-2"><!></button></div></aside> <div class="flex min-w-0 flex-1 flex-col"><header class="sticky top-0 z-30 flex h-14 shrink-0 items-center justify-between gap-3 border-b px-4 lg:px-6" style="background: var(--bg-surface); border-color: var(--border);"><div class="flex items-center gap-3"><button type="button" class="btn-ghost rounded-md p-1.5 lg:hidden" aria-label="Open navigation menu"><!></button> <div class="hidden items-center gap-2 rounded-full border px-2.5 py-1 text-xs sm:inline-flex" style="background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);" title="Live cluster stream"><span class="h-2 w-2 rounded-full"></span> <!> <span style="color: var(--text-muted);"> </span></div></div> <div class="flex items-center gap-2"><button type="button" class="btn btn-sm btn-ghost"><!> <span class="hidden text-xs capitalize sm:inline"> </span></button> <!></div></header> <main id="main-content" class="flex-1 p-4 lg:p-6"><!></main></div></div> <!>',1);function Qa(r,e){Ue(e,!0);const a=()=>Lt(Ft,"$page",s),[s,n]=Dt();let i=M(!1),t=M(!1),o=M(!1),I=M(""),C=M(""),W=M(""),F=M(""),w=M(!1);const z=[{label:"Overview",items:[{label:"Dashboard",href:"/",icon:ra,exact:!0},{label:"Analytics",href:"/analytics",icon:Ht},{label:"Security & Bots",href:"/security",icon:fa}]},{label:"Traffic & CDN",items:[{label:"Proxy Domains",href:"/domains",icon:Yt},{label:"Origins",href:"/origins",icon:ha},{label:"Certificates",href:"/certs",icon:qt},{label:"Global WAF",href:"/waf",icon:pa,adminOnly:!0}]},{label:"DNS",items:[{label:"DNS Zones",href:"/dns",icon:ia},{label:"Nameservers",href:"/nameservers",icon:ga},{label:"Geo-Routing",href:"/georouting",icon:Jt,adminOnly:!0}]},{label:"Edge Compute",items:[{label:"Aurora Rules & Maps",href:"/auroras",icon:ya},{label:"Flares / WASM",href:"/flares",icon:Zt}]},{label:"Storage & Static",items:[{label:"Nebula Static Sites",href:"/nebula",icon:Wt,exact:!0},{label:"Deploy Keys",href:"/nebula/keys",icon:ta},{label:"Quasar Buckets",href:"/quasar",icon:Xt}]},{label:"Cluster & Admin",items:[{label:"Edge Nodes & Peers",href:"/nodes",icon:Qt},{label:"Settings",href:"/settings",icon:va,adminOnly:!0},{label:"Users & API Keys",href:"/users",icon:ba,adminOnly:!0},{label:"Audit Log",href:"/audit",icon:ua,adminOnly:!0}]}];function G(c,x){return x.exact?c===x.href:x.href==="/"?c==="/":c===x.href||c.startsWith(x.href+"/")}let L=Ae(()=>z.map(c=>({...c,items:c.items.filter(x=>!x.adminOnly||$e.isAdmin)})).filter(c=>c.items.length>0));async function Y(){if(p(F,""),!l(I)||!l(C)){p(F,"Both current and new password are required.");return}if(l(C).length<8){p(F,"New password must be at least 8 characters.");return}if(l(C)!==l(W)){p(F,"New passwords do not match.");return}p(w,!0);try{await Et.put("/api/v1/me/password",{current_password:l(I),new_password:l(C)}),qe.success("Password updated successfully."),p(o,!1),p(I,""),p(C,""),p(W,"")}catch(c){p(F,c instanceof Ut?c.message:"Failed to update password.",!0)}finally{p(w,!1)}}var j=Ea(),Z=h(v(j),2),N=f(Z);{var le=c=>{var x=Na();U("click",x,()=>p(t,!1)),d(c,x)};O(N,c=>{l(t)&&c(le)})}var ae=h(N,2),ie=f(ae),he=f(ie),ve=h(f(he),2);{var Ie=c=>{var x=ka();d(c,x)};O(ve,c=>{l(i)||c(Ie)})}u(he);var fe=h(he,2),je=f(fe);We(je,{class:"h-4 w-4"}),u(fe),u(ie);var P=h(ie,2);Be(P,21,()=>l(L),c=>c.label,(c,x)=>{var H=Sa(),q=f(H);{var ee=B=>{var A=Ca(),Q=S(A,!0);V(()=>T(Q,l(x).label)),d(B,A)};O(q,B=>{l(i)||B(ee)})}var se=h(q,2);Be(se,21,()=>l(x).items,B=>B.href,(B,A)=>{const Q=Ae(()=>G(a().url.pathname,l(A))),ne=Ae(()=>l(A).icon);var oe=Pa(),X=f(oe),K=f(X);It(K,()=>l(ne),(me,Te)=>{Te(me,{class:"h-4 w-4 shrink-0"})});var Se=h(K,2);{var Ge=me=>{var Te=za(),Nt=S(Te,!0);V(()=>T(Nt,l(A).label)),d(me,Te)};O(Se,me=>{l(i)||me(Ge)})}u(X),u(oe),V(()=>{J(X,"href",l(A).href),J(X,"aria-current",l(Q)?"page":void 0),J(X,"title",l(i)?l(A).label:void 0),st(X,l(Q)?"background: var(--accent-muted); color: var(--accent-text);":"color: var(--text-secondary);")}),U("click",X,()=>p(t,!1)),d(B,oe)}),u(se),u(H),d(c,H)}),u(P);var D=h(P,2),re=f(D),ct=f(re);{var dt=c=>{da(c,{class:"h-4 w-4"})},ut=c=>{ca(c,{class:"h-4 w-4"})};O(ct,c=>{l(i)?c(dt):c(ut,-1)})}u(re),u(D),u(ae);var Ze=h(ae,2),Ke=f(Ze),Fe=f(Ke),pe=f(Fe),ht=f(pe);na(ht,{class:"h-5 w-5"}),u(pe);var Je=h(pe,2),Qe=f(Je),Xe=h(Qe,2);{var vt=c=>{var x=Ta(),H=v(x),q=S(H,!0);He(2),V(()=>T(q,ue.data.node_id)),d(c,x)};O(Xe,c=>{var x;(x=ue.data)!=null&&x.node_id&&c(vt)})}var ft=h(Xe,2),pt=S(ft,!0);u(Je),u(Fe);var Ye=h(Fe,2),ce=f(Ye),et=f(ce);{var mt=c=>{la(c,{class:"h-4 w-4"})},$t=c=>{ma(c,{class:"h-4 w-4"})},bt=c=>{oa(c,{class:"h-4 w-4"})};O(et,c=>{de.preference==="dark"?c(mt):de.preference==="light"?c($t,1):c(bt,-1)})}var gt=h(et,2),yt=S(gt,!0);u(ce);var xt=h(ce,2);{var _t=c=>{var x=Aa(),H=v(x),q=f(H),ee=S(q,!0),se=h(q,2),B=S(se,!0);u(H);var A=h(H,2),Q=f(A);aa(Q,{class:"h-4 w-4"}),u(A);var ne=h(A,2),oe=f(ne);sa(oe,{class:"h-3.5 w-3.5"}),He(2),u(ne),V(()=>{T(ee,$e.user.username),T(B,$e.isAdmin?"admin":"operator")}),U("click",A,()=>p(o,!0)),U("click",ne,()=>$e.logout()),d(c,x)};O(xt,c=>{$e.user&&c(_t)})}u(Ye),u(Ke);var tt=h(Ke,2),wt=f(tt);Re(wt,()=>e.children),u(tt),u(Ze),u(Z);var Mt=h(Z,2);it(Mt,{get open(){return l(o)},title:"Change Password",subtitle:"Update your admin account password.",size:"sm",onClose:()=>p(o,!1),footer:x=>{var H=La(),q=v(H),ee=h(q,2),se=S(ee,!0);V(()=>{ee.disabled=l(w),T(se,l(w)?"Updating…":"Update password")}),U("click",q,()=>p(o,!1)),d(x,H)},children:(x,H)=>{var q=qa(),ee=f(q);{var se=K=>{var Se=Da(),Ge=S(Se,!0);V(()=>T(Ge,l(F))),d(K,Se)};O(ee,K=>{l(F)&&K(se)})}var B=h(ee,2),A=h(f(B),2);Le(A),u(B);var Q=h(B,2),ne=h(f(Q),2);Le(ne),u(Q);var oe=h(Q,2),X=h(f(oe),2);Le(X),u(oe),u(q),lt("submit",q,K=>{K.preventDefault(),Y()}),De(A,()=>l(I),K=>p(I,K)),De(ne,()=>l(C),K=>p(C,K)),De(X,()=>l(W),K=>p(W,K)),d(x,q)},$$slots:{footer:!0,default:!0}}),V(()=>{var c;Ve(ae,1,`fixed inset-y-0 left-0 z-50 flex flex-col border-r transition-all duration-150 lg:static lg:translate-x-0 ${l(t)?"translate-x-0":"-translate-x-full"} ${l(i)?"w-16":"w-60"}`),J(re,"aria-label",l(i)?"Expand sidebar":"Collapse sidebar"),J(pe,"aria-expanded",l(t)),st(Qe,`background: ${ue.isStale||!ue.connected?"var(--warning-text)":((c=ue.data)==null?void 0:c.health_status)==="healthy"?"var(--success-text)":"var(--warning-text)"};`),T(pt,ue.freshnessLabel),J(ce,"aria-label",`Switch color theme (current: ${de.preference??""})`),J(ce,"title",`Theme: ${de.preference??""} (click to switch)`),T(yt,de.preference)}),U("click",fe,()=>p(t,!1)),U("click",re,()=>p(i,!l(i))),U("click",pe,()=>p(t,!l(t))),U("click",ce,()=>de.cycle()),d(r,j),Oe(),n()}Ee(["click"]);var we,Me,Ne,ke,Ce,ze,Pe;class Ua{constructor(){R(this,we,M(!1));R(this,Me,M("Confirm"));R(this,Ne,M("Are you sure?"));R(this,ke,M("Confirm"));R(this,Ce,M("Cancel"));R(this,ze,M(!1));R(this,Pe,M(""));te(this,"resolver",null)}get open(){return l(_(this,we))}set open(e){p(_(this,we),e,!0)}get title(){return l(_(this,Me))}set title(e){p(_(this,Me),e,!0)}get message(){return l(_(this,Ne))}set message(e){p(_(this,Ne),e,!0)}get confirmLabel(){return l(_(this,ke))}set confirmLabel(e){p(_(this,ke),e,!0)}get cancelLabel(){return l(_(this,Ce))}set cancelLabel(e){p(_(this,Ce),e,!0)}get danger(){return l(_(this,ze))}set danger(e){p(_(this,ze),e,!0)}get requireText(){return l(_(this,Pe))}set requireText(e){p(_(this,Pe),e,!0)}ask(e){return this.title=e.title,this.message=e.message,this.confirmLabel=e.confirmLabel??"Confirm",this.cancelLabel=e.cancelLabel??"Cancel",this.danger=e.danger??!1,this.requireText=e.requireText??"",this.open=!0,new Promise(a=>{this.resolver=a})}accept(){var e;this.open=!1,(e=this.resolver)==null||e.call(this,!0),this.resolver=null}cancel(){var e;this.open=!1,(e=this.resolver)==null||e.call(this,!1),this.resolver=null}}we=new WeakMap,Me=new WeakMap,Ne=new WeakMap,ke=new WeakMap,Ce=new WeakMap,ze=new WeakMap,Pe=new WeakMap;const E=new Ua;var Oa=k('<button type="button" class="btn btn-secondary"> </button> <button type="button"> </button>',1),Va=k('<div class="mt-4"><label class="label" for="confirm-require-input">Type <code class="font-mono font-semibold"> </code> to confirm</label> <input id="confirm-require-input" type="text" class="input font-mono" autocomplete="off"/></div>'),Ia=k('<p class="text-sm leading-relaxed" style="color: var(--text-secondary);"> </p> <!>',1);function Xa(r,e){Ue(e,!0);let a=M("");ot(()=>{E.open||p(a,"")});let s=Ae(()=>!E.requireText||l(a).trim()===E.requireText.trim());it(r,{get open(){return E.open},get title(){return E.title},size:"sm",onClose:()=>E.cancel(),footer:i=>{var t=Oa(),o=v(t),I=S(o,!0),C=h(o,2),W=S(C,!0);V(()=>{T(I,E.cancelLabel),Ve(C,1,`btn ${E.danger?"btn-danger":"btn-primary"}`),C.disabled=!l(s),T(W,E.confirmLabel)}),U("click",o,()=>E.cancel()),U("click",C,()=>E.accept()),d(i,t)},children:(i,t)=>{var o=Ia(),I=v(o),C=S(I,!0),W=h(I,2);{var F=w=>{var z=Va(),G=f(z),L=h(f(G)),Y=S(L,!0);He(),u(G);var j=h(G,2);Le(j),u(z),V(()=>{T(Y,E.requireText),J(j,"placeholder",E.requireText)}),De(j,()=>l(a),Z=>p(a,Z)),d(w,z)};O(W,w=>{E.requireText&&w(F)})}V(()=>T(C,E.message)),d(i,o)},$$slots:{footer:!0,default:!0}}),Oe()}Ee(["click"]);var ja=k('<button type="button" class="btn btn-sm btn-secondary shrink-0"> </button>'),Ka=k('<div style="background: var(--bg-surface); border-color: var(--border-strong); color: var(--text-primary);"><span class="mt-0.5 shrink-0"><!></span> <div class="min-w-0 flex-1 text-sm leading-snug"> </div> <!> <button type="button" class="btn-ghost rounded p-1" aria-label="Dismiss notification"><!></button></div>'),Fa=k('<div class="pointer-events-none fixed bottom-4 right-4 z-[600] flex max-w-sm flex-col gap-2 sm:w-96" role="region" aria-label="Notifications" aria-live="polite" aria-atomic="false"></div>');function Ya(r,e){Ue(e,!1);const a={success:"border-l-4 border-l-green-500",error:"border-l-4 border-l-red-500",warning:"border-l-4 border-l-amber-500",info:"border-l-4 border-l-blue-500"};Ot();var s=Fa();Be(s,5,()=>qe.items,n=>n.id,(n,i)=>{var t=Ka(),o=f(t),I=f(o);{var C=N=>{Rt(N,{class:"h-4 w-4",style:"color: var(--success-text);"})},W=N=>{Bt(N,{class:"h-4 w-4",style:"color: var(--danger-text);"})},F=N=>{$a(N,{class:"h-4 w-4",style:"color: var(--warning-text);"})},w=N=>{ea(N,{class:"h-4 w-4",style:"color: var(--accent-text);"})};O(I,N=>{l(i).variant==="success"?N(C):l(i).variant==="error"?N(W,1):l(i).variant==="warning"?N(F,2):N(w,-1)})}u(o);var z=h(o,2),G=S(z,!0),L=h(z,2);{var Y=N=>{var le=ja(),ae=S(le,!0);V(()=>T(ae,l(i).actionLabel)),U("click",le,()=>qe.runAction(l(i).id)),d(N,le)};O(L,N=>{l(i).actionLabel&&N(Y)})}var j=h(L,2),Z=f(j);We(Z,{class:"h-3.5 w-3.5"}),u(j),u(t),V(()=>{Ve(t,1,`pointer-events-auto flex items-start gap-2.5 rounded-lg border px-3.5 py-3 shadow-lg ${a[l(i).variant]??""}`),J(t,"role",l(i).variant==="error"?"alert":"status"),T(G,l(i).message)}),U("click",j,()=>qe.dismiss(l(i).id)),d(n,t)}),u(s),d(r,s),Oe()}Ee(["click"]);export{Qa as A,Qt as C,Xt as D,Yt as G,ta as K,it as M,ia as N,ha as S,$a as T,ba as U,We as X,fa as a,va as b,E as c,pa as d,ua as e,ue as f,Xa as g,Ya as h,Jt as i,Ht as j,Rt as k,aa as l,Ft as p,Re as s,qe as t};
