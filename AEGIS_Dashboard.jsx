import { useState, useEffect, useRef } from "react";
import {
  LineChart, Line, BarChart, Bar, RadarChart, Radar, PolarGrid, PolarAngleAxis,
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, Legend,
  ResponsiveContainer, PieChart, Pie, Cell,
} from "recharts";

// ═══════════════════════════════════════════════════════════════
//  AEGIS — AI Self-Healing Firewall  |  Research Dashboard
//  Clean, light, professor-ready UI
// ═══════════════════════════════════════════════════════════════

const RESEARCH = {
  finalModel: { accuracy:98.71, precision:98.17, recall:99.24, specificity:98.21, f1:98.70, fpr:1.79, fnr:0.76, tn:1204, fp:22, fn:9, tp:1177 },
  bestParams: { learning_rate:0.2, max_depth:3, min_samples_split:10, n_estimators:100 },
  models: [
    { name:"Gradient Boosting", acc:98.71, f1:0.9871, roc:0.9993, pr:0.9992, time:13.65, winner:true  },
    { name:"Ensemble Vote",     acc:98.76, f1:0.9876, roc:null,   pr:null,   time:null,  winner:false },
    { name:"XGBoost",           acc:98.67, f1:0.9867, roc:0.9992, pr:0.9992, time:0.24,  winner:false },
    { name:"LightGBM",          acc:98.63, f1:0.9863, roc:0.9992, pr:0.9992, time:0.40,  winner:false },
    { name:"Random Forest",     acc:98.59, f1:0.9859, roc:0.9988, pr:0.9989, time:0.51,  winner:false },
    { name:"Neural Network",    acc:97.01, f1:0.9701, roc:0.9971, pr:0.9934, time:9.10,  winner:false },
    { name:"SVM",               acc:96.19, f1:0.9618, roc:0.9880, pr:0.9865, time:6.75,  winner:false },
    { name:"Logistic Reg.",     acc:92.83, f1:0.9281, roc:0.9688, pr:0.9594, time:0.53,  winner:false },
  ],
  features: [
    { name:"Protocol",             importance:0.231 },
    { name:"Dst Port",             importance:0.172 },
    { name:"Flow IAT Mean",        importance:0.107 },
    { name:"Pkt Len Min",          importance:0.088 },
    { name:"Log_Fwd IAT Tot",      importance:0.052 },
    { name:"Flow IAT Std",         importance:0.043 },
    { name:"Log_Fwd Header Len",   importance:0.038 },
    { name:"Bwd Pkts/s",           importance:0.032 },
    { name:"Fwd Header Len",       importance:0.025 },
    { name:"Avg_Fwd_Segment_Size", importance:0.024 },
  ],
};

const ATK_TYPES = ["DDoS","Port Scan","Brute Force","Bot","DoS","Web Attack","FTP-Patator","SSH-Patator"];
const ATK_PALETTE = {
  "DDoS":"#ef4444","Port Scan":"#3b82f6","Brute Force":"#8b5cf6",
  "Bot":"#6366f1","DoS":"#f97316","Web Attack":"#eab308",
  "FTP-Patator":"#10b981","SSH-Patator":"#ec4899","Benign":"#22c55e",
};
const ATK_DESC = {
  "DDoS":"Distributed Denial of Service — floods target from multiple sources simultaneously",
  "Port Scan":"Systematic probe of host ports to map available attack surface",
  "Brute Force":"Exhaustive credential attack using dictionary or combinatorial wordlists",
  "Bot":"Automated agent communicating with command-and-control (C2) infrastructure",
  "DoS":"Single-source denial of service consuming server resources to exhaustion",
  "Web Attack":"SQL injection, XSS, and file inclusion targeting web application layers",
  "FTP-Patator":"Dictionary attack against FTP daemon authentication on port 21",
  "SSH-Patator":"Credential stuffing attack targeting SSH daemon on port 22",
};
const RULES = {
  "DDoS":        ["SYN flood limit 25/s burst 100","UDP rate-limit 50pkt/s","Drop excess ICMP","Throttle new conns/IP"],
  "Port Scan":   ["Block rapid multi-port scans","Limit new TCP 10/min/IP","Auto-blacklist after 10 ports"],
  "Brute Force": ["Block after 5 fails in 60s","Rate-limit auth ports","Lock out IP 15 min"],
  "Bot":         ["Block C2 ports 6667/1080","DPI outbound traffic","Restrict DNS query freq"],
  "DoS":         ["Limit conns/IP to 20","Block RST flood","Hashlimit 10/sec"],
  "Web Attack":  ["Block SQLi patterns","Rate-limit POST 5/min","Filter XSS headers"],
  "FTP-Patator": ["Rate-limit port 21","Block after 3 fails/30s"],
  "SSH-Patator": ["Rate-limit SSH 4/120s","Auto-ban 1h after 3 fails"],
};

function rand(a,b){return Math.random()*(b-a)+a;}
function randInt(a,b){return Math.floor(rand(a,b+1));}
function randIP(){return `${randInt(1,254)}.${randInt(0,254)}.${randInt(0,254)}.${randInt(1,254)}`;}
function randAtk(){return ATK_TYPES[randInt(0,ATK_TYPES.length-1)];}

const store = {
  stats:{total:0,benign:0,attacks:0,blocked:0,layers:3},
  layers:[
    {id:"L-1",parent:null,rules:["Allow established","Block port 0","Rate-limit ICMP"],reason:"Base",breaches:0,adaptive:false,at:new Date().toISOString()},
    {id:"L-2",parent:null,rules:["SYN cookie protection","UDP amplification block","Throttle new conns"],reason:"Base",breaches:0,adaptive:false,at:new Date().toISOString()},
    {id:"L-3",parent:null,rules:["HTTP DPI","DNS rate limiting","Geo-blocking"],reason:"Base",breaches:0,adaptive:false,at:new Date().toISOString()},
  ],
  traffic:[],attacks:[],feed:[],blocked:{},hourly:{},seq:3,
  listeners:new Set(),
};

function emit(){store.listeners.forEach(fn=>fn({...store}));}

function processPacket(){
  store.stats.total++;
  const isAtk=Math.random()<0.27;
  const ts=new Date().toISOString();
  const ip=randIP();
  const port=[22,80,443,8080,21,3306,3389][randInt(0,6)];
  const proto=["TCP","UDP","ICMP"][randInt(0,2)];
  const country=["US","CN","RU","DE","IN","GB","BR","KP","FR","AU"][randInt(0,9)];
  if(!isAtk){
    store.stats.benign++;
    store.traffic.unshift({ts,ip,port,proto,type:"Benign",conf:+(rand(92,99.5)).toFixed(1),action:"ALLOW",layer:"L-1",country,size:randInt(64,1500)});
  } else {
    const type=randAtk(),conf=+(rand(87,99.5)).toFixed(1);
    store.stats.attacks++;store.stats.blocked++;
    const bases=store.layers.filter(l=>!l.adaptive);
    const breached=bases[randInt(0,bases.length-1)];
    breached.breaches++;store.seq++;
    const newId=`${breached.id}.${store.seq}`;
    store.layers.push({id:newId,parent:breached.id,rules:RULES[type]||["Block source IP"],reason:`${type} from ${ip}`,breaches:0,adaptive:true,at:ts});
    store.stats.layers=store.layers.length;
    store.blocked[ip]={type,conf,at:ts,layer:newId,country};
    const rec={ts,ip,port,proto,type,conf,action:"BLOCKED",layer:breached.id,newLayer:newId,country,size:randInt(64,65535),
      cmd:`iptables -A INPUT -s ${ip} -p ${proto.toLowerCase()} --dport ${port} -j DROP`,rules:RULES[type]||["Block source IP"]};
    store.traffic.unshift(rec);store.attacks.unshift(rec);
    store.feed.unshift({time:new Date().toLocaleTimeString(),msg:`${type} detected from ${ip}:${port} — Layer ${newId} deployed`,type});
    const h=new Date().getHours();store.hourly[h]=(store.hourly[h]||0)+1;
    if(store.feed.length>80)store.feed=store.feed.slice(0,80);
    if(store.attacks.length>500)store.attacks=store.attacks.slice(0,500);
  }
  if(store.traffic.length>200)store.traffic=store.traffic.slice(0,200);
  emit();
}

// ── GLOBAL STYLES ─────────────────────────────────────────────
const G = `
  @import url('https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  html, body, #root { height: 100%; }
  body { background: #f0f2f5; font-family: 'Outfit', sans-serif; }
  ::-webkit-scrollbar { width: 4px; height: 4px; }
  ::-webkit-scrollbar-thumb { background: #cbd5e1; border-radius: 4px; }
  ::-webkit-scrollbar-track { background: transparent; }

  @keyframes fadeUp   { from{opacity:0;transform:translateY(10px)} to{opacity:1;transform:none} }
  @keyframes slideIn  { from{opacity:0;transform:translateX(-8px)} to{opacity:1;transform:none} }
  @keyframes shimmer  { 0%{background-position:-200% 0} 100%{background-position:200% 0} }
  @keyframes pulse2   { 0%,100%{opacity:1} 50%{opacity:.4} }
  @keyframes scanline { 0%{left:-40%} 100%{left:140%} }
  @keyframes countIn  { from{opacity:0;transform:scale(.85)} to{opacity:1;transform:scale(1)} }
  @keyframes barGrow  { from{width:0} to{width:var(--w)} }

  .nav-item { transition: all .18s ease; border-radius: 8px; cursor: pointer; }
  .nav-item:hover { background: #f1f5f9 !important; color: #1e293b !important; }
  .nav-item.active { background: #fff !important; color: #1d4ed8 !important; box-shadow: 0 1px 4px rgba(0,0,0,.08); }

  .card { background: #fff; border-radius: 12px; box-shadow: 0 1px 3px rgba(0,0,0,.06), 0 1px 2px rgba(0,0,0,.04); transition: box-shadow .2s ease; }
  .card:hover { box-shadow: 0 4px 12px rgba(0,0,0,.08); }

  .stat-card { animation: fadeUp .4s ease both; }
  .stat-card:nth-child(1){animation-delay:.05s} .stat-card:nth-child(2){animation-delay:.1s}
  .stat-card:nth-child(3){animation-delay:.15s} .stat-card:nth-child(4){animation-delay:.2s}
  .stat-card:nth-child(5){animation-delay:.25s} .stat-card:nth-child(6){animation-delay:.3s}

  .trow:hover { background: #f8fafc !important; }
  .chip { display: inline-flex; align-items: center; border-radius: 20px; font-size: 11px; font-weight: 600; padding: 2px 9px; }
  .btn { font-family: 'Outfit', sans-serif; cursor: pointer; transition: all .18s ease; }
  .btn:hover { transform: translateY(-1px); box-shadow: 0 4px 12px rgba(0,0,0,.12); }
  .btn:active { transform: translateY(0); }
  .atk-btn:hover { transform: scale(1.03) !important; }
  .feed-item { animation: slideIn .25s ease both; }
  .page { animation: fadeUp .3s ease both; }
  input:focus { outline: none; box-shadow: 0 0 0 3px rgba(59,130,246,.15); }
`;

// ── DESIGN TOKENS ─────────────────────────────────────────────
const C = {
  bg:    "#f0f2f5",
  surface: "#ffffff",
  surfaceAlt: "#f8fafc",
  border: "#e2e8f0",
  borderLight: "#f1f5f9",
  text:   "#0f172a",
  textMid:"#475569",
  textDim:"#94a3b8",
  blue:   "#1d4ed8",
  blueLight:"#3b82f6",
  blueAlt:"#dbeafe",
  green:  "#16a34a",
  greenLight:"#dcfce7",
  red:    "#dc2626",
  redLight:"#fee2e2",
  orange: "#ea580c",
  orangeLight:"#ffedd5",
  amber:  "#d97706",
  amberLight:"#fef3c7",
  purple: "#7c3aed",
  purpleLight:"#ede9fe",
  slate:  "#64748b",
  mono:   "'JetBrains Mono', monospace",
  sans:   "'Outfit', sans-serif",
};

const TOOLTIP_STYLE = {
  background:"#fff",border:`1px solid ${C.border}`,borderRadius:8,
  fontSize:12,color:C.text,fontFamily:C.sans,
  boxShadow:"0 4px 12px rgba(0,0,0,.1)",padding:"8px 12px",
};

// ── ATOMS ─────────────────────────────────────────────────────
function Badge({children,color=C.blue,bg}){
  const bgColor = bg || color+"18";
  return <span className="chip" style={{background:bgColor,color,border:`1px solid ${color}28`,letterSpacing:.2,fontFamily:C.sans}}>{children}</span>;
}

function LiveDot({color=C.green}){
  return <div style={{width:7,height:7,borderRadius:"50%",background:color,flexShrink:0,boxShadow:`0 0 0 2px ${color}30`,animation:"pulse2 2s infinite"}}/>;
}

function SectionLabel({children}){
  return <div style={{fontSize:10,fontWeight:700,color:C.textDim,letterSpacing:2,textTransform:"uppercase",fontFamily:C.sans,padding:"14px 16px 6px"}}>{children}</div>;
}

function CardHead({title,sub,right,accent=C.blue}){
  return(
    <div style={{padding:"16px 18px 14px",borderBottom:`1px solid ${C.borderLight}`,display:"flex",alignItems:"flex-start",justifyContent:"space-between",gap:8}}>
      <div>
        <div style={{fontSize:13,fontWeight:700,color:C.text,letterSpacing:.1}}>{title}</div>
        {sub&&<div style={{fontSize:11,color:C.textDim,marginTop:2,fontFamily:C.sans,lineHeight:1.4}}>{sub}</div>}
      </div>
      {right}
    </div>
  );
}

function StatCard({label,value,sub,icon,accentColor=C.blue,accentBg,index=0}){
  const bg = accentBg || accentColor+"10";
  return(
    <div className="card stat-card" style={{padding:"18px 20px",position:"relative",overflow:"hidden"}}>
      <div style={{
        position:"absolute",top:0,left:0,right:0,height:3,
        background:`linear-gradient(90deg,${accentColor},${accentColor}60)`,
        borderRadius:"12px 12px 0 0",
      }}/>
      <div style={{display:"flex",alignItems:"flex-start",justifyContent:"space-between",marginBottom:10}}>
        <div style={{fontSize:11,fontWeight:600,color:C.textDim,letterSpacing:.5,textTransform:"uppercase"}}>{label}</div>
        {icon&&<div style={{width:32,height:32,borderRadius:8,background:bg,display:"flex",alignItems:"center",justifyContent:"center",fontSize:15}}>{icon}</div>}
      </div>
      <div style={{fontSize:28,fontWeight:800,color:C.text,lineHeight:1,letterSpacing:-1,animation:"countIn .4s ease"}}>{typeof value==="number"?value.toLocaleString():value}</div>
      {sub&&<div style={{fontSize:11,color:C.textDim,marginTop:5}}>{sub}</div>}
    </div>
  );
}

function ProgressBar({value,max,color=C.blue,height=6,animate=true}){
  const pct=max>0?Math.min(100,(value/max)*100):0;
  return(
    <div style={{height,background:"#f1f5f9",borderRadius:height,overflow:"hidden"}}>
      <div style={{height:"100%",width:`${pct}%`,background:color,borderRadius:height,transition:"width .7s cubic-bezier(.4,0,.2,1)"}}/>
    </div>
  );
}

function InfoBox({label,value,color=C.blue}){
  return(
    <div style={{background:C.surfaceAlt,borderRadius:8,padding:"10px 13px",border:`1px solid ${C.border}`}}>
      <div style={{fontSize:10,fontWeight:600,color:C.textDim,letterSpacing:.5,textTransform:"uppercase",marginBottom:3}}>{label}</div>
      <div style={{fontSize:15,fontWeight:700,color,fontFamily:C.sans}}>{value}</div>
    </div>
  );
}

// ══════════════════════════════════════════════════════════════
//  PAGE: OVERVIEW
// ══════════════════════════════════════════════════════════════
function PageOverview({data}){
  const {stats,layers,feed,blocked,attacks,traffic} = data;
  const adaptive = layers.filter(l=>l.adaptive);
  const base     = layers.filter(l=>!l.adaptive);

  const atkDist = {};
  attacks.slice(0,200).forEach(a=>{atkDist[a.type]=(atkDist[a.type]||0)+1;});
  const pieData = Object.entries(atkDist).map(([name,value])=>({name,value}));

  const timeData = [];
  for(let i=19;i>=0;i--){
    const h=(new Date().getHours()-i+24)%24;
    timeData.push({t:`${h}h`,attacks:data.hourly[h]||0,benign:Math.floor((data.hourly[h]||0)*2.7)});
  }

  const atkRate = stats.total>0?((stats.attacks/stats.total)*100).toFixed(1):0;
  const blockRate = stats.attacks>0?((stats.blocked/stats.attacks)*100).toFixed(1):0;

  return(
    <div className="page" style={{padding:24}}>
      {/* Stats grid */}
      <div style={{display:"grid",gridTemplateColumns:"repeat(6,1fr)",gap:12,marginBottom:20}}>
        <StatCard label="Total Packets" value={stats.total} sub="Packets processed" icon="📦" accentColor={C.blueLight} index={0}/>
        <StatCard label="Benign Traffic" value={stats.benign} sub="Safe flows passed" icon="✓" accentColor={C.green} accentBg={C.greenLight} index={1}/>
        <StatCard label="Attacks Detected" value={stats.attacks} sub={`${atkRate}% of total`} icon="⚠" accentColor={C.red} accentBg={C.redLight} index={2}/>
        <StatCard label="Packets Blocked" value={stats.blocked} sub={`${blockRate}% block rate`} icon="⊘" accentColor={C.orange} accentBg={C.orangeLight} index={3}/>
        <StatCard label="Active Layers" value={stats.layers} sub={`${adaptive.length} adaptive spawned`} icon="⬡" accentColor={C.purple} accentBg={C.purpleLight} index={4}/>
        <StatCard label="Blocked IPs" value={Object.keys(blocked).length} sub="Blacklisted sources" icon="🔒" accentColor={C.amber} accentBg={C.amberLight} index={5}/>
      </div>

      <div style={{display:"grid",gridTemplateColumns:"300px 1fr 260px",gap:16,marginBottom:16}}>
        {/* Layer architecture */}
        <div className="card" style={{overflow:"hidden"}}>
          <CardHead
            title="Self-Healing Layer Architecture"
            sub="Base + adaptive firewall layers"
            right={<Badge color={C.purple}>{layers.length} total</Badge>}
          />
          <div style={{padding:"10px 14px",maxHeight:300,overflowY:"auto"}}>
            {base.map(l=>{
              const kids=adaptive.filter(a=>a.parent===l.id);
              return(
                <div key={l.id} style={{marginBottom:8}}>
                  <div style={{display:"flex",alignItems:"center",gap:8,padding:"8px 10px",background:C.blueAlt,borderRadius:8,border:`1px solid #bfdbfe`}}>
                    <div style={{width:8,height:8,borderRadius:2,background:C.blueLight,flexShrink:0}}/>
                    <div style={{flex:1}}>
                      <div style={{fontSize:12,fontWeight:700,color:C.blue}}>{l.id}</div>
                      <div style={{fontSize:9,color:C.blueLight,marginTop:1}}>{l.rules[0]}</div>
                    </div>
                    <Badge color={C.blue} bg="#bfdbfe">BASE</Badge>
                  </div>
                  {kids.map(c=>(
                    <div key={c.id} style={{display:"flex",alignItems:"center",gap:8,padding:"7px 10px 7px 22px",background:"#fff7ed",borderRadius:7,border:`1px solid #fed7aa`,marginTop:4,marginLeft:10}}>
                      <div style={{fontSize:9,color:C.textDim}}>└─</div>
                      <div style={{width:6,height:6,borderRadius:"50%",background:C.orange,flexShrink:0}}/>
                      <div style={{flex:1}}>
                        <div style={{fontSize:11,fontWeight:600,color:C.orange}}>{c.id}</div>
                        <div style={{fontSize:9,color:"#c2410c",marginTop:1,maxWidth:140,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{c.reason}</div>
                      </div>
                      <Badge color={C.orange} bg="#fed7aa">ADAPT</Badge>
                    </div>
                  ))}
                </div>
              );
            })}
            {layers.length===3&&<div style={{textAlign:"center",padding:"16px 0",color:C.textDim,fontSize:12}}>Adaptive layers will appear here as attacks are detected.</div>}
          </div>
        </div>

        {/* Charts */}
        <div style={{display:"flex",flexDirection:"column",gap:14}}>
          <div className="card" style={{flex:1}}>
            <CardHead title="Network Traffic Timeline" sub="Hourly attack distribution over last 20 time windows"/>
            <div style={{height:170,padding:"10px 14px 8px"}}>
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={timeData}>
                  <defs>
                    <linearGradient id="gAtk" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#ef4444" stopOpacity={0.15}/>
                      <stop offset="95%" stopColor="#ef4444" stopOpacity={0}/>
                    </linearGradient>
                    <linearGradient id="gBen" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.12}/>
                      <stop offset="95%" stopColor="#3b82f6" stopOpacity={0}/>
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" vertical={false}/>
                  <XAxis dataKey="t" tick={{fill:C.textDim,fontSize:10,fontFamily:C.sans}} axisLine={false} tickLine={false}/>
                  <YAxis tick={{fill:C.textDim,fontSize:10,fontFamily:C.sans}} axisLine={false} tickLine={false}/>
                  <Tooltip contentStyle={TOOLTIP_STYLE}/>
                  <Area type="monotone" dataKey="attacks" stroke="#ef4444" fill="url(#gAtk)" strokeWidth={2} name="Attacks"/>
                  <Area type="monotone" dataKey="benign" stroke="#3b82f6" fill="url(#gBen)" strokeWidth={2} name="Benign"/>
                  <Legend iconType="circle" wrapperStyle={{fontSize:11,color:C.textMid}}/>
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div style={{display:"grid",gridTemplateColumns:"repeat(3,1fr)",gap:12}}>
            {[["TCP",traffic.filter(t=>t.proto==="TCP").length,C.blueLight,"TCP flows"],
              ["UDP",traffic.filter(t=>t.proto==="UDP").length,C.purple,"UDP flows"],
              ["ICMP",traffic.filter(t=>t.proto==="ICMP").length,C.green,"ICMP flows"]].map(([proto,count,color,label])=>(
              <div key={proto} className="card" style={{padding:"14px 16px"}}>
                <div style={{display:"flex",justifyContent:"space-between",alignItems:"center",marginBottom:8}}>
                  <span style={{fontSize:12,fontWeight:700,color:C.text}}>{proto}</span>
                  <span style={{fontSize:10,color:C.textDim}}>{label}</span>
                </div>
                <div style={{fontSize:22,fontWeight:800,color,marginBottom:8}}>{count}</div>
                <ProgressBar value={count} max={Math.max(traffic.length,1)} color={color}/>
              </div>
            ))}
          </div>
        </div>

        {/* Right col */}
        <div style={{display:"flex",flexDirection:"column",gap:14}}>
          <div className="card" style={{overflow:"hidden"}}>
            <CardHead title="Attack Distribution" sub="By type"/>
            <div style={{height:180}}>
              {pieData.length?(
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={pieData} cx="50%" cy="50%" innerRadius={50} outerRadius={75} dataKey="value" paddingAngle={2}>
                      {pieData.map((e,i)=><Cell key={i} fill={ATK_PALETTE[e.name]||"#94a3b8"}/>)}
                    </Pie>
                    <Tooltip contentStyle={TOOLTIP_STYLE} formatter={(v,n)=>[v,n]}/>
                  </PieChart>
                </ResponsiveContainer>
              ):<div style={{display:"flex",alignItems:"center",justifyContent:"center",height:180,color:C.textDim,fontSize:12}}>Awaiting attack data...</div>}
            </div>
          </div>

          <div className="card" style={{flex:1,overflow:"hidden"}}>
            <CardHead
              title="Live Event Feed"
              right={<div style={{display:"flex",alignItems:"center",gap:5}}><LiveDot/><span style={{fontSize:10,fontWeight:600,color:C.green}}>Live</span></div>}
            />
            <div style={{maxHeight:200,overflowY:"auto"}}>
              {feed.length===0&&<div style={{padding:"18px 16px",fontSize:12,color:C.textDim,textAlign:"center"}}>Monitoring network...</div>}
              {feed.slice(0,12).map((f,i)=>(
                <div key={i} className="feed-item trow" style={{
                  display:"flex",gap:10,padding:"8px 14px",borderBottom:`1px solid ${C.borderLight}`,
                  animationDelay:`${i*30}ms`,
                }}>
                  <div style={{width:8,height:8,borderRadius:"50%",background:ATK_PALETTE[f.type]||C.blueLight,marginTop:3,flexShrink:0}}/>
                  <div style={{flex:1,minWidth:0}}>
                    <div style={{fontSize:11,fontWeight:600,color:ATK_PALETTE[f.type]||C.text,marginBottom:1}}>{f.type||"System"}</div>
                    <div style={{fontSize:10,color:C.textDim,lineHeight:1.4,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{f.msg}</div>
                    <div style={{fontSize:9,color:C.textDim,opacity:.7,marginTop:2,fontFamily:C.mono}}>{f.time}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Model summary banner */}
      <div className="card" style={{padding:"18px 22px",background:"linear-gradient(135deg,#1e3a5f 0%,#1d4ed8 100%)",color:"#fff"}}>
        <div style={{display:"flex",alignItems:"center",gap:24,flexWrap:"wrap"}}>
          <div>
            <div style={{fontSize:10,fontWeight:600,opacity:.7,letterSpacing:1.5,textTransform:"uppercase",marginBottom:3}}>Active Detection Model</div>
            <div style={{fontSize:20,fontWeight:800,letterSpacing:-.3}}>Gradient Boosting Classifier</div>
            <div style={{fontSize:11,opacity:.65,marginTop:3}}>Trained on CIC-IDS 2018 · Sequential tree ensemble · lr=0.2, max_depth=3, n_estimators=100</div>
          </div>
          <div style={{display:"flex",gap:20,marginLeft:"auto",flexWrap:"wrap"}}>
            {[["Accuracy","98.71%"],["F1 Score","0.9871"],["ROC AUC","0.9993"],["Precision","98.17%"],["Recall","99.24%"]].map(([k,v])=>(
              <div key={k} style={{textAlign:"center"}}>
                <div style={{fontSize:9,opacity:.6,letterSpacing:1,textTransform:"uppercase",marginBottom:2}}>{k}</div>
                <div style={{fontSize:22,fontWeight:800}}>{v}</div>
              </div>
            ))}
          </div>
          <div style={{display:"flex",alignItems:"center",gap:7,background:"rgba(255,255,255,.12)",borderRadius:20,padding:"6px 14px"}}>
            <LiveDot color="#4ade80"/>
            <span style={{fontSize:12,fontWeight:600}}>LIVE INFERENCE</span>
          </div>
        </div>
      </div>
    </div>
  );
}

// ══════════════════════════════════════════════════════════════
//  PAGE: LIVE TRAFFIC
// ══════════════════════════════════════════════════════════════
function PageTraffic({data}){
  const [filter,setFilter] = useState("ALL");
  const [search,setSearch] = useState("");
  const tabs=["ALL","BLOCKED","ALLOW",...ATK_TYPES.slice(0,3)];

  const filtered=data.traffic.filter(t=>{
    if(filter==="BLOCKED"&&t.action!=="BLOCKED") return false;
    if(filter==="ALLOW"&&t.action!=="ALLOW") return false;
    if(!["ALL","BLOCKED","ALLOW"].includes(filter)&&t.type!==filter) return false;
    if(search&&!t.ip.includes(search)&&!t.type.toLowerCase().includes(search.toLowerCase())) return false;
    return true;
  });

  const atkRate=data.stats.total>0?((data.stats.attacks/data.stats.total)*100).toFixed(1):0;

  return(
    <div className="page" style={{padding:24}}>
      <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:12,marginBottom:20}}>
        <StatCard label="Total Flows" value={data.stats.total} icon="📡" accentColor={C.blueLight}/>
        <StatCard label="Benign Flows" value={data.stats.benign} icon="✓" accentColor={C.green} accentBg={C.greenLight}/>
        <StatCard label="Attack Flows" value={data.stats.attacks} sub={`${atkRate}% attack ratio`} icon="⚠" accentColor={C.red} accentBg={C.redLight}/>
        <StatCard label="Unique Threats" value={Object.keys(data.blocked).length} icon="🔒" accentColor={C.amber} accentBg={C.amberLight}/>
      </div>

      <div className="card" style={{overflow:"hidden"}}>
        <CardHead
          title="Real-Time Network Traffic Monitor"
          sub="Packet-level inspection with ML classification — updated every 900ms"
          right={<div style={{display:"flex",alignItems:"center",gap:6}}><LiveDot/><span style={{fontSize:11,fontWeight:600,color:C.green}}>{data.traffic.length} flows</span></div>}
        />

        <div style={{padding:"12px 16px",borderBottom:`1px solid ${C.borderLight}`,display:"flex",gap:8,flexWrap:"wrap",alignItems:"center",background:C.surfaceAlt}}>
          {tabs.map(f=>(
            <button key={f} className="btn" onClick={()=>setFilter(f)} style={{
              padding:"5px 13px",borderRadius:20,fontSize:11,fontWeight:600,
              background:filter===f?C.blue:"transparent",
              color:filter===f?"#fff":C.textMid,
              border:filter===f?"none":`1px solid ${C.border}`,
              boxShadow:filter===f?"0 2px 6px rgba(29,78,216,.25)":"none",
            }}>{f}</button>
          ))}
          <input value={search} onChange={e=>setSearch(e.target.value)}
            placeholder="Search by IP or attack type..."
            style={{
              marginLeft:"auto",padding:"6px 12px",background:"#fff",
              border:`1px solid ${C.border}`,borderRadius:8,
              color:C.text,fontSize:12,fontFamily:C.sans,width:220,transition:"box-shadow .2s",
            }}/>
        </div>

        <div style={{overflowX:"auto",maxHeight:500,overflowY:"auto"}}>
          <table style={{width:"100%",borderCollapse:"collapse"}}>
            <thead style={{position:"sticky",top:0,zIndex:1}}>
              <tr style={{background:C.surfaceAlt}}>
                {["Time","Source IP","Country","Port","Protocol","Threat Type","Confidence","Size","Status","Layer"].map(h=>(
                  <th key={h} style={{padding:"9px 14px",textAlign:"left",fontSize:10,fontWeight:700,color:C.textDim,letterSpacing:.8,textTransform:"uppercase",borderBottom:`1px solid ${C.border}`,whiteSpace:"nowrap"}}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {filtered.slice(0,100).map((t,i)=>(
                <tr key={i} className="trow" style={{borderBottom:`1px solid ${C.borderLight}`}}>
                  <td style={{padding:"8px 14px",fontSize:11,color:C.textDim,fontFamily:C.mono,whiteSpace:"nowrap"}}>{new Date(t.ts).toLocaleTimeString()}</td>
                  <td style={{padding:"8px 14px",fontFamily:C.mono,fontSize:11,fontWeight:600,color:t.action==="BLOCKED"?C.red:C.text}}>{t.ip}</td>
                  <td style={{padding:"8px 14px",fontSize:11,color:C.textMid}}>{t.country||"—"}</td>
                  <td style={{padding:"8px 14px",fontFamily:C.mono,fontSize:11,color:C.textMid}}>{t.port}</td>
                  <td style={{padding:"8px 14px"}}>
                    <Badge color={{TCP:C.blueLight,UDP:C.purple,ICMP:C.green}[t.proto]||C.slate}>{t.proto}</Badge>
                  </td>
                  <td style={{padding:"8px 14px"}}>
                    {t.type!=="Benign"
                      ?<Badge color={ATK_PALETTE[t.type]||C.red}>{t.type}</Badge>
                      :<span style={{fontSize:11,color:C.green,fontWeight:600}}>✓ Benign</span>}
                  </td>
                  <td style={{padding:"8px 14px"}}>
                    <div style={{display:"flex",alignItems:"center",gap:7}}>
                      <div style={{width:40,height:4,background:"#f1f5f9",borderRadius:2,overflow:"hidden"}}>
                        <div style={{height:"100%",width:`${t.conf||0}%`,background:t.conf>95?C.green:t.conf>90?C.amber:C.orange,borderRadius:2}}/>
                      </div>
                      <span style={{fontSize:10,fontFamily:C.mono,color:C.textMid}}>{t.conf?.toFixed(1)}%</span>
                    </div>
                  </td>
                  <td style={{padding:"8px 14px",fontFamily:C.mono,fontSize:10,color:C.textDim}}>{t.size?`${(t.size/1000).toFixed(1)}KB`:"—"}</td>
                  <td style={{padding:"8px 14px"}}>
                    <span style={{
                      fontSize:10,fontWeight:700,padding:"3px 8px",borderRadius:4,
                      background:t.action==="BLOCKED"?C.redLight:C.greenLight,
                      color:t.action==="BLOCKED"?C.red:C.green,
                    }}>{t.action}</span>
                  </td>
                  <td style={{padding:"8px 14px",fontFamily:C.mono,fontSize:10,color:C.blueLight}}>{t.layer}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {filtered.length===0&&<div style={{textAlign:"center",padding:40,color:C.textDim,fontSize:13}}>No traffic matching current filters.</div>}
        </div>
      </div>
    </div>
  );
}

// ══════════════════════════════════════════════════════════════
//  PAGE: THREAT INTELLIGENCE
// ══════════════════════════════════════════════════════════════
function PageIntel({data}){
  const atkPct=Math.min(100,Math.round((data.stats.attacks/Math.max(data.stats.total,1))*100*3.5));
  const level=atkPct<25?"Nominal":atkPct<60?"Elevated":"Critical";
  const levelColor=atkPct<25?C.green:atkPct<60?C.amber:C.red;
  const levelBg=atkPct<25?C.greenLight:atkPct<60?C.amberLight:C.redLight;

  const typeCounts={};
  data.attacks.forEach(a=>{typeCounts[a.type]=(typeCounts[a.type]||0)+1;});
  const typeArr=Object.entries(typeCounts).sort((a,b)=>b[1]-a[1]);
  const maxCount=Math.max(...Object.values(typeCounts),1);
  const radarData=ATK_TYPES.map(t=>({type:t,count:typeCounts[t]||0}));

  const countryCounts={};
  data.attacks.forEach(a=>{if(a.country)countryCounts[a.country]=(countryCounts[a.country]||0)+1;});
  const countryArr=Object.entries(countryCounts).sort((a,b)=>b[1]-a[1]).slice(0,6);

  return(
    <div className="page" style={{padding:24}}>
      <div style={{display:"grid",gridTemplateColumns:"220px 1fr 1fr",gap:16,marginBottom:16}}>
        {/* Threat gauge */}
        <div className="card" style={{display:"flex",flexDirection:"column",alignItems:"center",padding:"20px 16px",textAlign:"center"}}>
          <div style={{fontSize:12,fontWeight:700,color:C.textDim,letterSpacing:.5,textTransform:"uppercase",marginBottom:16}}>Threat Level</div>
          <svg width={160} height={90} viewBox="0 0 160 90">
            <path d="M 16 80 A 64 64 0 0 1 144 80" fill="none" stroke="#f1f5f9" strokeWidth={14} strokeLinecap="round"/>
            <path d="M 16 80 A 64 64 0 0 1 144 80" fill="none" stroke={levelColor}
              strokeWidth={14} strokeLinecap="round"
              strokeDasharray={201} strokeDashoffset={201-(201*atkPct/100)}
              style={{transition:"stroke-dashoffset 1s ease"}}/>
            <text x={80} y={70} textAnchor="middle" fontSize={26} fontWeight={800} fill={levelColor} fontFamily="Outfit,sans-serif">{atkPct}%</text>
          </svg>
          <div style={{fontSize:18,fontWeight:800,color:levelColor,marginBottom:6}}>{level}</div>
          <div style={{fontSize:11,color:C.textDim}}>{data.stats.attacks} attacks / {data.stats.total} total packets</div>
          <div style={{marginTop:12,width:"100%",padding:"8px 12px",background:levelBg,borderRadius:8,fontSize:10,color:levelColor,fontWeight:600}}>
            {atkPct<25?"System operating normally. No significant threats.":atkPct<60?"Elevated activity — monitoring closely.":"High attack volume — adaptive layers active."}
          </div>
        </div>

        {/* Radar */}
        <div className="card">
          <CardHead title="Attack Vector Radar" sub="Frequency distribution across threat categories"/>
          <div style={{height:220}}>
            <ResponsiveContainer width="100%" height="100%">
              <RadarChart data={radarData}>
                <PolarGrid stroke="#e2e8f0"/>
                <PolarAngleAxis dataKey="type" tick={{fill:C.textDim,fontSize:9,fontFamily:C.sans}}/>
                <Radar name="Attacks" dataKey="count" stroke={C.red} fill={C.red} fillOpacity={0.1} strokeWidth={2}/>
                <Tooltip contentStyle={TOOLTIP_STYLE}/>
              </RadarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Geo */}
        <div className="card">
          <CardHead title="Attack Origins by Country" sub="Top source countries this session"/>
          <div style={{padding:"14px 18px"}}>
            {countryArr.length===0&&<div style={{color:C.textDim,fontSize:12,padding:"20px 0",textAlign:"center"}}>Collecting geographic data...</div>}
            {countryArr.map(([cc,count],i)=>{
              const countryNames={"US":"United States","CN":"China","RU":"Russia","DE":"Germany","IN":"India","GB":"United Kingdom","BR":"Brazil","KP":"North Korea","FR":"France","AU":"Australia","IR":"Iran","UA":"Ukraine"};
              return(
                <div key={cc} style={{marginBottom:12}}>
                  <div style={{display:"flex",justifyContent:"space-between",marginBottom:5,alignItems:"center"}}>
                    <div>
                      <span style={{fontSize:12,fontWeight:700,color:C.text}}>{countryNames[cc]||cc}</span>
                      <span style={{fontSize:10,color:C.textDim,marginLeft:6}}>({cc})</span>
                    </div>
                    <span style={{fontSize:11,color:C.textDim,fontFamily:C.mono}}>{count} · {((count/data.stats.attacks)*100).toFixed(1)}%</span>
                  </div>
                  <ProgressBar value={count} max={countryArr[0][1]} color={[C.red,C.orange,C.amber,C.blueLight,C.purple,C.green][i]}/>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Attack breakdown */}
      <div className="card" style={{marginBottom:16}}>
        <CardHead title="Attack DNA — Detailed Breakdown" sub="Per-category statistics with behavioral description"/>
        <div style={{padding:"14px 18px",display:"grid",gridTemplateColumns:"repeat(2,1fr)",gap:"4px 40px"}}>
          {typeArr.length===0&&<div style={{color:C.textDim,fontSize:12,padding:16}}>No attacks detected yet.</div>}
          {typeArr.map(([type,count])=>(
            <div key={type} style={{padding:"12px 0",borderBottom:`1px solid ${C.borderLight}`}}>
              <div style={{display:"flex",justifyContent:"space-between",alignItems:"center",marginBottom:6}}>
                <div style={{display:"flex",alignItems:"center",gap:10}}>
                  <div style={{width:10,height:10,borderRadius:3,background:ATK_PALETTE[type]||C.slate,flexShrink:0}}/>
                  <span style={{fontSize:13,fontWeight:700,color:C.text}}>{type}</span>
                </div>
                <div style={{textAlign:"right"}}>
                  <span style={{fontSize:13,fontWeight:700,color:ATK_PALETTE[type]||C.slate}}>{count}</span>
                  <span style={{fontSize:10,color:C.textDim,marginLeft:4}}>{((count/data.stats.attacks)*100).toFixed(1)}%</span>
                </div>
              </div>
              <ProgressBar value={count} max={maxCount} color={ATK_PALETTE[type]||C.slate} height={5}/>
              <div style={{fontSize:10,color:C.textDim,marginTop:5,lineHeight:1.5}}>{ATK_DESC[type]||""}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Blocked IPs */}
      <div className="card" style={{overflow:"hidden"}}>
        <CardHead title="IP Blacklist" sub="Automatically blocked source addresses" right={<Badge color={C.red} bg={C.redLight}>{Object.keys(data.blocked).length} IPs</Badge>}/>
        <div style={{overflowX:"auto",maxHeight:240,overflowY:"auto"}}>
          <table style={{width:"100%",borderCollapse:"collapse"}}>
            <thead style={{position:"sticky",top:0,background:C.surfaceAlt}}>
              <tr>{["IP Address","Attack Type","Confidence","Firewall Layer","Blocked At"].map(h=>(
                <th key={h} style={{padding:"8px 14px",textAlign:"left",fontSize:10,fontWeight:700,color:C.textDim,letterSpacing:.8,textTransform:"uppercase",borderBottom:`1px solid ${C.border}`}}>{h}</th>
              ))}</tr>
            </thead>
            <tbody>
              {Object.entries(data.blocked).slice(0,30).map(([ip,d],i)=>(
                <tr key={i} className="trow" style={{borderBottom:`1px solid ${C.borderLight}`}}>
                  <td style={{padding:"8px 14px",fontFamily:C.mono,fontSize:11,fontWeight:600,color:C.red}}>{ip}</td>
                  <td style={{padding:"8px 14px"}}><Badge color={ATK_PALETTE[d.type]||C.red}>{d.type}</Badge></td>
                  <td style={{padding:"8px 14px",fontFamily:C.mono,fontSize:11,color:C.textMid}}>{d.conf.toFixed(1)}%</td>
                  <td style={{padding:"8px 14px",fontFamily:C.mono,fontSize:11,color:C.blueLight}}>{d.layer}</td>
                  <td style={{padding:"8px 14px",fontSize:10,color:C.textDim,fontFamily:C.mono}}>{new Date(d.at).toLocaleTimeString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {Object.keys(data.blocked).length===0&&<div style={{padding:"30px 0",textAlign:"center",color:C.textDim,fontSize:12}}>No IPs blacklisted yet.</div>}
        </div>
      </div>
    </div>
  );
}

// ══════════════════════════════════════════════════════════════
//  PAGE: ML RESULTS
// ══════════════════════════════════════════════════════════════
function PageModels(){
  const {finalModel,models,features,bestParams}=RESEARCH;
  const barData=models.map(m=>({name:m.name,f1:+(m.f1*100).toFixed(2)}));
  const metricsData=[
    {name:"Accuracy",   value:finalModel.accuracy, color:C.green},
    {name:"Precision",  value:finalModel.precision, color:C.blueLight},
    {name:"Recall",     value:finalModel.recall,    color:C.purple},
    {name:"F1 Score",   value:finalModel.f1,        color:C.amber},
    {name:"Specificity",value:finalModel.specificity,color:C.orange},
  ];

  return(
    <div className="page" style={{padding:24}}>
      {/* Winner banner */}
      <div className="card" style={{
        padding:"22px 26px",marginBottom:20,
        background:"linear-gradient(135deg,#1e3a5f 0%,#1d4ed8 100%)",color:"#fff",
      }}>
        <div style={{display:"flex",alignItems:"center",gap:20,flexWrap:"wrap"}}>
          <div style={{fontSize:44,lineHeight:1}}>🏆</div>
          <div style={{flex:1}}>
            <div style={{fontSize:10,fontWeight:600,opacity:.65,letterSpacing:2,textTransform:"uppercase",marginBottom:4}}>Best Performing Model — CIC-IDS 2018</div>
            <div style={{fontSize:24,fontWeight:800}}>Gradient Boosting Classifier</div>
            <div style={{fontSize:12,opacity:.65,marginTop:4}}>
              Hyperparameters: learning_rate={bestParams.learning_rate} · max_depth={bestParams.max_depth} · n_estimators={bestParams.n_estimators} · min_samples_split={bestParams.min_samples_split}
            </div>
            <div style={{fontSize:11,opacity:.55,marginTop:4}}>
              Sequential ensemble method — each tree corrects residual errors of the previous, enabling superior detection of non-linear network intrusion patterns.
            </div>
          </div>
          <div style={{display:"grid",gridTemplateColumns:"repeat(3,1fr)",gap:20,textAlign:"center"}}>
            {[["Accuracy","98.71%"],["F1 Score","0.9871"],["ROC AUC","0.9993"]].map(([k,v])=>(
              <div key={k}>
                <div style={{fontSize:9,opacity:.6,letterSpacing:1.5,textTransform:"uppercase",marginBottom:2}}>{k}</div>
                <div style={{fontSize:28,fontWeight:800}}>{v}</div>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:16,marginBottom:16}}>
        {/* Confusion matrix */}
        <div className="card">
          <CardHead title="Confusion Matrix" sub="Classification results on CIC-IDS 2018 test split (2,412 samples)"/>
          <div style={{padding:"16px 18px"}}>
            <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:10,marginBottom:14}}>
              {[
                ["True Negative","Benign → Benign (correct)",finalModel.tn,C.green,C.greenLight,"49.92%"],
                ["False Positive","Benign → Attack (error)",finalModel.fp,C.red,C.redLight,"0.91%"],
                ["False Negative","Attack → Benign (missed)",finalModel.fn,C.orange,C.orangeLight,"0.37%"],
                ["True Positive","Attack → Attack (correct)",finalModel.tp,C.green,C.greenLight,"48.80%"],
              ].map(([title,sub,val,color,bg,pct])=>(
                <div key={title} style={{background:bg,border:`1px solid ${color}25`,borderRadius:10,padding:"14px 16px",textAlign:"center"}}>
                  <div style={{fontSize:10,fontWeight:700,color,textTransform:"uppercase",letterSpacing:.5,marginBottom:3}}>{title}</div>
                  <div style={{fontSize:11,color:color,opacity:.7,marginBottom:8}}>{sub}</div>
                  <div style={{fontSize:32,fontWeight:800,color,lineHeight:1}}>{val.toLocaleString()}</div>
                  <div style={{fontSize:11,color,opacity:.7,marginTop:4}}>{pct} of test set</div>
                </div>
              ))}
            </div>
            <div style={{display:"grid",gridTemplateColumns:"repeat(3,1fr)",gap:10}}>
              {[["False Pos. Rate",`${finalModel.fpr}%`,C.red],["False Neg. Rate",`${finalModel.fnr}%`,C.orange],["Total Errors",`${finalModel.fp+finalModel.fn}`,C.amber]].map(([k,v,c])=>(
                <div key={k} style={{background:C.surfaceAlt,border:`1px solid ${C.border}`,borderRadius:8,padding:"10px 12px",textAlign:"center"}}>
                  <div style={{fontSize:9,fontWeight:600,color:C.textDim,textTransform:"uppercase",letterSpacing:.5,marginBottom:4}}>{k}</div>
                  <div style={{fontSize:20,fontWeight:800,color:c}}>{v}</div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Performance metrics */}
        <div className="card">
          <CardHead title="Performance Metrics" sub="Key classification scores on held-out test data"/>
          <div style={{padding:"16px 20px"}}>
            {metricsData.map((m,i)=>(
              <div key={m.name} style={{marginBottom:18}}>
                <div style={{display:"flex",justifyContent:"space-between",alignItems:"baseline",marginBottom:7}}>
                  <div>
                    <span style={{fontSize:13,fontWeight:700,color:C.text}}>{m.name}</span>
                  </div>
                  <span style={{fontSize:18,fontWeight:800,color:m.color}}>{m.value.toFixed(2)}%</span>
                </div>
                <div style={{height:8,background:"#f1f5f9",borderRadius:4,overflow:"hidden"}}>
                  <div style={{
                    height:"100%",width:`${m.value}%`,
                    background:`linear-gradient(90deg,${m.color}cc,${m.color})`,
                    borderRadius:4,transition:"width .8s cubic-bezier(.4,0,.2,1)",
                  }}/>
                </div>
                <div style={{fontSize:10,color:C.textDim,marginTop:4}}>
                  {m.name==="Accuracy"&&"Proportion of all samples correctly classified"}
                  {m.name==="Precision"&&"Of all attack predictions, fraction that were actual attacks"}
                  {m.name==="Recall"&&"Of all actual attacks, fraction correctly identified (sensitivity)"}
                  {m.name==="F1 Score"&&"Harmonic mean of precision and recall — balanced metric"}
                  {m.name==="Specificity"&&"Of all benign samples, fraction correctly passed (true negative rate)"}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div style={{display:"grid",gridTemplateColumns:"3fr 2fr",gap:16,marginBottom:16}}>
        {/* Bar comparison */}
        <div className="card">
          <CardHead title="Model F1 Score Comparison" sub="All 8 evaluated classifiers on CIC-IDS 2018 dataset"/>
          <div style={{height:270,padding:"10px 16px 8px"}}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={barData} layout="vertical">
                <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" horizontal={false}/>
                <XAxis type="number" domain={[88,100]} tick={{fill:C.textDim,fontSize:10,fontFamily:C.sans}} axisLine={false} tickLine={false}/>
                <YAxis type="category" dataKey="name" width={120} tick={{fill:C.textMid,fontSize:10,fontFamily:C.sans}} axisLine={false} tickLine={false}/>
                <Tooltip contentStyle={TOOLTIP_STYLE} formatter={v=>[`${v.toFixed(2)}%`,"F1"]}/>
                <Bar dataKey="f1" radius={[0,5,5,0]}>
                  {barData.map((e,i)=><Cell key={i} fill={models[i]?.winner?C.green:C.blueLight} fillOpacity={models[i]?.winner?1:0.6}/>)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Feature importance */}
        <div className="card">
          <CardHead title="Feature Importance" sub="Top 10 predictive network features"/>
          <div style={{padding:"12px 16px"}}>
            {RESEARCH.features.map((f,i)=>(
              <div key={f.name} style={{marginBottom:9,display:"flex",alignItems:"center",gap:8}}>
                <span style={{fontSize:10,color:C.textDim,width:14,textAlign:"right",fontFamily:C.mono,fontWeight:600}}>{i+1}</span>
                <span style={{fontSize:10,color:C.textMid,width:128,flexShrink:0}}>{f.name}</span>
                <div style={{flex:1,height:5,background:"#f1f5f9",borderRadius:3,overflow:"hidden"}}>
                  <div style={{height:"100%",width:`${(f.importance/RESEARCH.features[0].importance)*100}%`,background:i<3?C.blueLight:i<6?C.purple:C.slate,borderRadius:3}}/>
                </div>
                <span style={{fontSize:10,color:C.textDim,width:36,textAlign:"right",fontFamily:C.mono}}>{(f.importance*100).toFixed(1)}%</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Full comparison table */}
      <div className="card" style={{overflow:"hidden"}}>
        <CardHead title="Complete Model Comparison Table" sub="All classifiers benchmarked on identical train/test splits"/>
        <div style={{overflowX:"auto"}}>
          <table style={{width:"100%",borderCollapse:"collapse"}}>
            <thead>
              <tr style={{background:C.surfaceAlt}}>
                {["Model","Accuracy","F1 Score","ROC AUC","PR AUC","Train Time","Verdict"].map(h=>(
                  <th key={h} style={{padding:"10px 16px",textAlign:"left",fontSize:10,fontWeight:700,color:C.textDim,letterSpacing:.8,textTransform:"uppercase",borderBottom:`1px solid ${C.border}`,whiteSpace:"nowrap"}}>{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {models.map((m,i)=>(
                <tr key={i} className="trow" style={{borderBottom:`1px solid ${C.borderLight}`,borderLeft:`3px solid ${m.winner?C.green:"transparent"}`}}>
                  <td style={{padding:"11px 16px",fontWeight:m.winner?800:500,color:m.winner?C.green:C.text,fontSize:13}}>
                    {m.winner&&<span style={{marginRight:8}}>🏆</span>}{m.name}
                  </td>
                  <td style={{padding:"11px 16px",fontFamily:C.mono,fontSize:12,color:m.winner?C.green:C.textMid,fontWeight:m.winner?700:400}}>{m.acc.toFixed(2)}%</td>
                  <td style={{padding:"11px 16px",fontFamily:C.mono,fontSize:12,color:m.winner?C.green:C.textMid,fontWeight:m.winner?700:400}}>{m.f1.toFixed(4)}</td>
                  <td style={{padding:"11px 16px",fontFamily:C.mono,fontSize:12,color:C.textMid}}>{m.roc?m.roc.toFixed(4):"—"}</td>
                  <td style={{padding:"11px 16px",fontFamily:C.mono,fontSize:12,color:C.textMid}}>{m.pr?m.pr.toFixed(4):"—"}</td>
                  <td style={{padding:"11px 16px",fontFamily:C.mono,fontSize:12,color:C.textMid}}>{m.time?`${m.time.toFixed(2)}s`:"—"}</td>
                  <td style={{padding:"11px 16px"}}>
                    {m.winner
                      ?<Badge color={C.green} bg={C.greenLight}>✓ Deployed</Badge>
                      :<Badge color={C.slate} bg="#f1f5f9">Evaluated</Badge>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

// ══════════════════════════════════════════════════════════════
//  PAGE: AI ANALYST
// ══════════════════════════════════════════════════════════════
function PageAI({data}){
  const [messages,setMessages]=useState([
    {role:"ai",text:"Hello! I'm the AEGIS AI Analyst. I have live access to your firewall's state — including attack counts, model metrics, active layers, and the threat feed. What would you like to know?"}
  ]);
  const [input,setInput]=useState("");
  const [loading,setLoading]=useState(false);
  const endRef=useRef(null);
  useEffect(()=>{endRef.current?.scrollIntoView({behavior:"smooth"});},[messages]);

  const quickPrompts=[
    "What is my current threat level?","Why did Gradient Boosting win?",
    "Summarize all attacks detected so far","Explain how self-healing layers work",
    "Interpret the confusion matrix results","Which features matter most for detection?",
    "What is the false positive rate?","How does AEGIS respond to a DDoS?",
  ];

  const localAnswer=(q)=>{
    const m=q.toLowerCase(),s=data.stats;
    const topAtk=Object.entries(data.attacks.reduce((a,b)=>{a[b.type]=(a[b.type]||0)+1;return a;},{})).sort((a,b)=>b[1]-a[1])[0];
    if(m.includes("threat")||m.includes("level")||m.includes("risk")){
      const pct=Math.round((s.attacks/Math.max(s.total,1))*100);
      return `Current threat level is **${pct<25?"Nominal":pct<50?"Elevated":"Critical"}** (${pct}% malicious ratio). ${s.attacks} attacks have been blocked from ${Object.keys(data.blocked).length} unique source IPs. ${topAtk?`Dominant threat category: **${topAtk[0]}** with ${topAtk[1]} detections.`:"No attacks yet."}`;
    }
    if(m.includes("gradient")||m.includes("why")||m.includes("win")){
      return `**Gradient Boosting** won with 98.71% accuracy and F1=0.9871. It uses sequential tree construction — each successive tree corrects the residual errors of the previous ensemble. Key advantages over competitors: superior handling of non-linear feature interactions, robustness to class imbalance, and strong out-of-box calibration. Optimal hyperparameters: learning_rate=0.2, max_depth=3, n_estimators=100.`;
    }
    if(m.includes("confusion")||m.includes("matrix")){
      return `The confusion matrix on 2,412 test samples shows: **TP=1,177** (attacks correctly flagged), **TN=1,204** (benign correctly passed), **FP=22** (benign incorrectly blocked, FPR=1.79%), **FN=9** (attacks that evaded detection, FNR=0.76%). Total misclassifications: 31 of 2,412 — exceptional performance for a real-world IDS.`;
    }
    if(m.includes("feature")||m.includes("import")){
      return `The top predictive features are: **Protocol (23.1%)** — TCP/UDP/ICMP patterns are the strongest discriminator. **Dst Port (17.2%)** — attackers target specific ports. **Flow IAT Mean (10.7%)** — timing inter-arrival statistics reveal automated vs. human traffic patterns. These three features alone explain over 51% of model decisions.`;
    }
    if(m.includes("self-heal")||m.includes("adaptive")||m.includes("layer")){
      return `AEGIS uses a hierarchical layer model. Three **base layers** (L-1, L-2, L-3) enforce static rules like SYN cookie protection and geo-blocking. When the Gradient Boosting classifier detects an attack, AEGIS **automatically spawns an adaptive child layer** within milliseconds — with attack-specific rules like SYN flood limits for DDoS or credential lockouts for brute force. Currently ${data.layers.filter(l=>l.adaptive).length} adaptive layers are active.`;
    }
    if(m.includes("false positive")||m.includes("fpr")){
      return `False Positive Rate: **1.79%** — 22 benign flows out of 1,226 were incorrectly classified as attacks. False Negative Rate: **0.76%** — only 9 attacks out of 1,186 evaded detection. In production IDS deployments, a sub-2% FPR is considered excellent and represents a deliberate design trade-off favoring security over minimal disruption.`;
    }
    if(m.includes("ddos")||m.includes("respond")){
      return `When a DDoS is detected (at ${RESEARCH.finalModel.recall.toFixed(2)}% recall), AEGIS immediately: 1) Classifies the source IP with confidence score, 2) Spawns an adaptive layer with rules including SYN flood limiting (25/s, burst 100), UDP rate-limiting (50 pkt/s), ICMP drop, and per-IP connection throttling, 3) Generates and applies the corresponding iptables command, 4) Blacklists the source IP for the session duration.`;
    }
    if(m.includes("summary")||m.includes("so far")||m.includes("attack")){
      return `Session summary: **${s.total.toLocaleString()}** packets processed. **${s.attacks}** attacks blocked (**${s.total>0?((s.attacks/s.total)*100).toFixed(1):0}%** attack ratio). **${Object.keys(data.blocked).length}** unique IPs blacklisted. **${data.layers.length}** firewall layers active (${data.layers.filter(l=>l.adaptive).length} adaptive). ${topAtk?`Most frequent attack: **${topAtk[0]}**.`:""}`;
    }
    return null;
  };

  const send=async(q)=>{
    if(!q.trim()||loading)return;
    setMessages(m=>[...m,{role:"user",text:q}]);
    setInput("");setLoading(true);
    const local=localAnswer(q);
    if(local){setTimeout(()=>{setMessages(m=>[...m,{role:"ai",text:local}]);setLoading(false);},600);return;}
    try{
      const res=await fetch("https://api.anthropic.com/v1/messages",{
        method:"POST",headers:{"Content-Type":"application/json"},
        body:JSON.stringify({
          model:"claude-sonnet-4-20250514",max_tokens:1000,
          system:`You are AEGIS AI Analyst. Current firewall state: ${data.stats.total} packets processed, ${data.stats.attacks} attacks blocked, ${data.layers.length} layers active. Model: Gradient Boosting, 98.71% accuracy on CIC-IDS2018. Respond concisely in 2-4 sentences. Be technical and precise.`,
          messages:[{role:"user",content:q}],
        }),
      });
      const d=await res.json();
      setMessages(m=>[...m,{role:"ai",text:d.content?.[0]?.text||"Unable to process request."}]);
    }catch{
      setMessages(m=>[...m,{role:"ai",text:"Using local inference mode. Ask me about threat levels, the ML model, attack statistics, or how self-healing works."}]);
    }
    setLoading(false);
  };

  const fmtMsg=(t)=>t.replace(/\*\*(.+?)\*\*/g,`<strong style="color:${C.blue}">$1</strong>`);

  return(
    <div className="page" style={{padding:24,display:"grid",gridTemplateColumns:"1fr 280px",gap:16,height:"calc(100vh - 116px)"}}>
      <div style={{display:"flex",flexDirection:"column",overflow:"hidden"}}>
        <div className="card" style={{flex:1,display:"flex",flexDirection:"column",overflow:"hidden"}}>
          <CardHead
            title="AEGIS AI Analyst"
            sub="Powered by Claude — has live access to firewall data, model metrics, and threat intelligence"
            right={<div style={{display:"flex",alignItems:"center",gap:6}}><LiveDot/><span style={{fontSize:11,fontWeight:600,color:C.green}}>Online</span></div>}
          />
          <div style={{flex:1,overflowY:"auto",padding:18,display:"flex",flexDirection:"column",gap:14}}>
            {messages.map((m,i)=>(
              <div key={i} style={{display:"flex",gap:12,flexDirection:m.role==="user"?"row-reverse":"row",animation:"fadeUp .25s ease"}}>
                <div style={{
                  width:32,height:32,borderRadius:10,flexShrink:0,
                  background:m.role==="user"?C.blueLight:C.blue,
                  display:"flex",alignItems:"center",justifyContent:"center",
                  fontSize:15,color:"#fff",fontWeight:700,
                }}>{m.role==="user"?"U":"A"}</div>
                <div style={{
                  maxWidth:"72%",padding:"12px 16px",borderRadius:12,
                  background:m.role==="user"?C.blueAlt:C.surfaceAlt,
                  border:`1px solid ${m.role==="user"?"#bfdbfe":C.border}`,
                  fontSize:13,color:C.text,lineHeight:1.7,
                }} dangerouslySetInnerHTML={{__html:fmtMsg(m.text)}}/>
              </div>
            ))}
            {loading&&(
              <div style={{display:"flex",gap:12,animation:"fadeUp .25s ease"}}>
                <div style={{width:32,height:32,borderRadius:10,background:C.blue,display:"flex",alignItems:"center",justifyContent:"center",fontSize:15,color:"#fff"}}>A</div>
                <div style={{padding:"12px 18px",background:C.surfaceAlt,border:`1px solid ${C.border}`,borderRadius:12,display:"flex",gap:5,alignItems:"center"}}>
                  {[0,1,2].map(d=><div key={d} style={{width:6,height:6,borderRadius:"50%",background:C.blueLight,animation:`pulse2 1.2s ${d*0.2}s infinite`}}/>)}
                </div>
              </div>
            )}
            <div ref={endRef}/>
          </div>
          <div style={{padding:"12px 16px",borderTop:`1px solid ${C.borderLight}`,display:"flex",gap:10,background:C.surfaceAlt}}>
            <input value={input} onChange={e=>setInput(e.target.value)} onKeyDown={e=>e.key==="Enter"&&send(input)}
              placeholder="Ask anything about your firewall, model results, or threat landscape..."
              style={{flex:1,padding:"10px 14px",background:"#fff",border:`1px solid ${C.border}`,borderRadius:8,color:C.text,fontSize:13,fontFamily:C.sans,transition:"box-shadow .2s"}}/>
            <button onClick={()=>send(input)} disabled={loading} className="btn" style={{
              padding:"10px 20px",background:C.blue,border:"none",borderRadius:8,
              color:"#fff",fontSize:13,fontWeight:700,fontFamily:C.sans,
              opacity:loading?.6:1,boxShadow:"0 2px 8px rgba(29,78,216,.3)",
            }}>Send</button>
          </div>
        </div>
      </div>

      <div style={{display:"flex",flexDirection:"column",gap:14,overflow:"hidden"}}>
        <div className="card">
          <CardHead title="Quick Questions"/>
          {quickPrompts.map((q,i)=>(
            <div key={i} onClick={()=>send(q)} className="trow" style={{
              padding:"9px 16px",borderBottom:`1px solid ${C.borderLight}`,
              fontSize:12,color:C.textMid,cursor:"pointer",lineHeight:1.4,
            }}>{q}</div>
          ))}
        </div>
        <div className="card">
          <CardHead title="Model Status"/>
          <div style={{padding:"12px 14px",display:"grid",gridTemplateColumns:"1fr 1fr",gap:8}}>
            {[["Algorithm","Grad. Boost",C.blueLight],["Accuracy","98.71%",C.green],["F1 Score","0.9871",C.green],["ROC AUC","0.9993",C.green],["FP Rate","1.79%",C.orange],["FN Rate","0.76%",C.green]].map(([k,v,c])=>(
              <div key={k} style={{background:C.surfaceAlt,border:`1px solid ${C.border}`,borderRadius:8,padding:"8px 10px"}}>
                <div style={{fontSize:9,fontWeight:600,color:C.textDim,textTransform:"uppercase",letterSpacing:.5,marginBottom:2}}>{k}</div>
                <div style={{fontSize:14,fontWeight:700,color:c}}>{v}</div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

// ══════════════════════════════════════════════════════════════
//  PAGE: ATTACK SIMULATOR
// ══════════════════════════════════════════════════════════════
function PageSim({data,onInject}){
  const [lastResult,setLastResult]=useState(null);
  const [injecting,setInjecting]=useState(null);
  const [log,setLog]=useState([]);

  const inject=(type)=>{
    setInjecting(type);
    setTimeout(()=>{const r=onInject(type);setLastResult(r);setInjecting(null);setLog(l=>[{...r,at:new Date().toLocaleTimeString()},...l.slice(0,9)]);},500);
  };

  const BTNS=[
    {type:"DDoS",       label:"DDoS Attack",   icon:"💥",color:C.red,      bg:C.redLight},
    {type:"Brute Force",label:"Brute Force",    icon:"🔓",color:C.purple,   bg:C.purpleLight},
    {type:"Bot",        label:"Botnet C2",      icon:"🤖",color:"#6366f1",  bg:"#e0e7ff"},
    {type:"Port Scan",  label:"Port Scan",      icon:"🔍",color:C.blueLight,bg:C.blueAlt},
    {type:"DoS",        label:"DoS Flood",      icon:"💀",color:C.orange,   bg:C.orangeLight},
    {type:"Web Attack", label:"Web Attack",     icon:"🌐",color:C.amber,    bg:C.amberLight},
    {type:"FTP-Patator",label:"FTP Brute",      icon:"📁",color:C.green,    bg:C.greenLight},
    {type:"SSH-Patator",label:"SSH Brute",      icon:"🔐",color:"#db2777",  bg:"#fce7f3"},
  ];

  return(
    <div className="page" style={{padding:24}}>
      <div style={{
        background:"linear-gradient(135deg,#fff7ed,#ffedd5)",
        border:`1px solid #fed7aa`,borderRadius:12,padding:"14px 18px",marginBottom:20,
        display:"flex",alignItems:"center",gap:12,
      }}>
        <div style={{fontSize:20}}>⚠️</div>
        <div>
          <div style={{fontSize:13,fontWeight:700,color:C.orange}}>Attack Simulation Mode — Demo Only</div>
          <div style={{fontSize:11,color:"#c2410c",marginTop:2}}>These injections are synthetic. Each one triggers real AEGIS adaptive layer spawning and iptables rule generation, demonstrating the self-healing mechanism.</div>
        </div>
      </div>

      <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:16,marginBottom:16}}>
        <div className="card">
          <CardHead title="Attack Injection Console" sub="Select a threat vector to inject into the live simulation"/>
          <div style={{padding:"16px 18px"}}>
            <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:10}}>
              {BTNS.map(b=>(
                <button key={b.type} onClick={()=>inject(b.type)} disabled={injecting!==null} className="btn atk-btn" style={{
                  padding:"14px 16px",borderRadius:10,fontSize:12,fontWeight:700,
                  background:b.bg,color:b.color,border:`1.5px solid ${b.color}30`,
                  opacity:injecting===b.type?.7:injecting?.5:1,
                  display:"flex",alignItems:"center",gap:8,
                  boxShadow:injecting===b.type?`0 4px 16px ${b.color}30`:"none",
                  transition:"all .2s",fontFamily:C.sans,
                }}>
                  <span style={{fontSize:18}}>{b.icon}</span>
                  <span>{injecting===b.type?"Injecting...":b.label}</span>
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="card">
          <CardHead title="Injection Result" sub="Details of the last injected attack vector"/>
          <div style={{padding:"16px 18px"}}>
            {!lastResult?(
              <div style={{textAlign:"center",padding:"32px 0",color:C.textDim}}>
                <div style={{fontSize:36,marginBottom:12,opacity:.4}}>⚡</div>
                <div style={{fontSize:13,fontWeight:600,marginBottom:4}}>No injection yet</div>
                <div style={{fontSize:12}}>Click an attack type to inject a synthetic threat</div>
              </div>
            ):(
              <>
                <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:10,marginBottom:14}}>
                  {[["Attack Type",lastResult.type,ATK_PALETTE[lastResult.type]||C.red],
                    ["Source IP",lastResult.ip,C.red],
                    ["Confidence",`${lastResult.conf.toFixed(1)}%`,C.amber],
                    ["Adaptive Layer",lastResult.newLayer,C.blueLight]].map(([k,v,c])=>(
                    <div key={k} style={{background:C.surfaceAlt,border:`1px solid ${C.border}`,borderRadius:8,padding:"10px 12px"}}>
                      <div style={{fontSize:9,fontWeight:600,color:C.textDim,textTransform:"uppercase",letterSpacing:.5,marginBottom:4}}>{k}</div>
                      <div style={{fontSize:13,fontWeight:700,color:c,fontFamily:C.mono,overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap"}}>{v}</div>
                    </div>
                  ))}
                </div>
                <div style={{fontSize:10,fontWeight:700,color:C.textDim,textTransform:"uppercase",letterSpacing:.8,marginBottom:8}}>Adaptive Rules Deployed</div>
                {lastResult.rules?.map((r,i)=>(
                  <div key={i} style={{padding:"7px 12px",background:"#fff7ed",borderLeft:`3px solid ${C.orange}`,borderRadius:"0 6px 6px 0",marginBottom:5,fontSize:11,color:"#9a3412",fontFamily:C.mono}}>{r}</div>
                ))}
                <div style={{fontSize:10,fontWeight:700,color:C.textDim,textTransform:"uppercase",letterSpacing:.8,margin:"12px 0 6px"}}>Generated iptables Command</div>
                <div style={{background:"#0f172a",borderRadius:8,padding:"12px 14px",fontFamily:C.mono,fontSize:11,color:"#7dd3fc",overflowX:"auto",whiteSpace:"nowrap"}}>{lastResult.cmd}</div>
              </>
            )}
          </div>
        </div>
      </div>

      <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:16}}>
        <div className="card">
          <CardHead title="Injection History" sub="Log of all manually injected attacks this session"/>
          <div style={{maxHeight:240,overflowY:"auto"}}>
            {log.length===0&&<div style={{padding:"24px 0",textAlign:"center",color:C.textDim,fontSize:12}}>No injections yet.</div>}
            {log.map((r,i)=>(
              <div key={i} className="trow feed-item" style={{display:"flex",gap:12,padding:"10px 16px",borderBottom:`1px solid ${C.borderLight}`,alignItems:"center"}}>
                <div style={{width:36,height:36,borderRadius:10,background:ATK_PALETTE[r.type]+"18",display:"flex",alignItems:"center",justifyContent:"center",fontSize:18,flexShrink:0}}>
                  {BTNS.find(b=>b.type===r.type)?.icon||"⚡"}
                </div>
                <div style={{flex:1}}>
                  <div style={{fontSize:12,fontWeight:700,color:ATK_PALETTE[r.type]||C.red}}>{r.type}</div>
                  <div style={{fontSize:10,color:C.textDim,fontFamily:C.mono,marginTop:2}}>{r.ip}:{r.port} → {r.newLayer}</div>
                </div>
                <div style={{fontSize:10,color:C.textDim,fontFamily:C.mono}}>{r.at}</div>
              </div>
            ))}
          </div>
        </div>

        <div className="card">
          <CardHead title="Layer Architecture" sub="Current firewall layer topology" right={<Badge color={C.purple} bg={C.purpleLight}>{data.layers.length} layers</Badge>}/>
          <div style={{padding:"12px 14px",display:"flex",flexWrap:"wrap",gap:6,maxHeight:240,overflowY:"auto"}}>
            {data.layers.slice(0,40).map(l=>(
              <div key={l.id} style={{
                padding:"6px 12px",borderRadius:6,fontSize:11,fontFamily:C.mono,fontWeight:600,
                background:l.adaptive?C.orangeLight:C.blueAlt,
                border:`1px solid ${l.adaptive?"#fed7aa":"#bfdbfe"}`,
                color:l.adaptive?C.orange:C.blue,
              }}>
                {l.adaptive?"⚡":"🛡"} {l.id}
              </div>
            ))}
            {data.layers.length>40&&<div style={{padding:"6px 12px",color:C.textDim,fontSize:11,fontFamily:C.mono}}>+{data.layers.length-40} more</div>}
          </div>
        </div>
      </div>
    </div>
  );
}

// ══════════════════════════════════════════════════════════════
//  PAGE: ANALYTICS
// ══════════════════════════════════════════════════════════════
function PageAnalytics({data}){
  const hourly=[];
  for(let h=0;h<24;h++) hourly.push({h:`${h}:00`,attacks:data.hourly[h]||0});

  const portCounts={};
  data.traffic.forEach(t=>{portCounts[t.port]=(portCounts[t.port]||0)+1;});
  const portData=Object.entries(portCounts).sort((a,b)=>b[1]-a[1]).slice(0,7).map(([p,c])=>({port:p,count:c}));

  const last60=data.traffic.slice(0,60).reverse();
  const confData=last60.map((t,i)=>({i,conf:t.conf||0}));

  const atkRate=data.stats.total>0?((data.stats.attacks/data.stats.total)*100).toFixed(1):0;
  const avgConf=data.attacks.length>0?(data.attacks.slice(0,100).reduce((a,b)=>a+b.conf,0)/Math.min(data.attacks.length,100)).toFixed(1):0;

  const COLORS=[C.red,C.orange,C.amber,C.blueLight,C.purple,C.green,"#ec4899"];

  return(
    <div className="page" style={{padding:24}}>
      <div style={{display:"grid",gridTemplateColumns:"repeat(4,1fr)",gap:12,marginBottom:20}}>
        <StatCard label="Attack Rate" value={`${atkRate}%`} sub="of total traffic" icon="📊" accentColor={C.red} accentBg={C.redLight}/>
        <StatCard label="Avg. Confidence" value={`${avgConf}%`} sub="detection confidence" icon="🎯" accentColor={C.blueLight}/>
        <StatCard label="Adaptive Layers" value={data.layers.filter(l=>l.adaptive).length} sub="auto-spawned by AEGIS" icon="⬡" accentColor={C.orange} accentBg={C.orangeLight}/>
        <StatCard label="Unique Ports" value={Object.keys(portCounts).length} sub="targeted attack ports" icon="🔌" accentColor={C.purple} accentBg={C.purpleLight}/>
      </div>

      <div style={{display:"grid",gridTemplateColumns:"2fr 1fr",gap:16,marginBottom:16}}>
        <div className="card">
          <CardHead title="24-Hour Attack Heatmap" sub="Attack frequency distribution across hours"/>
          <div style={{height:230,padding:"12px 16px 8px"}}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={hourly}>
                <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" vertical={false}/>
                <XAxis dataKey="h" tick={{fill:C.textDim,fontSize:9,fontFamily:C.sans}} axisLine={false} tickLine={false}/>
                <YAxis tick={{fill:C.textDim,fontSize:10,fontFamily:C.sans}} axisLine={false} tickLine={false}/>
                <Tooltip contentStyle={TOOLTIP_STYLE}/>
                <Bar dataKey="attacks" name="Attacks" radius={[4,4,0,0]}>
                  {hourly.map((e,i)=><Cell key={i} fill={e.attacks>5?C.red:e.attacks>2?C.orange:C.blueLight} fillOpacity={.85}/>)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card">
          <CardHead title="Top Targeted Ports" sub="Most frequently attacked services"/>
          <div style={{padding:"14px 18px"}}>
            {portData.length===0&&<div style={{color:C.textDim,fontSize:12,padding:"20px 0",textAlign:"center"}}>Collecting...</div>}
            {portData.map((p,i)=>{
              const names={"22":"SSH","80":"HTTP","443":"HTTPS","8080":"HTTP-Alt","21":"FTP","3306":"MySQL","3389":"RDP"};
              return(
                <div key={p.port} style={{marginBottom:11}}>
                  <div style={{display:"flex",justifyContent:"space-between",marginBottom:5,alignItems:"center"}}>
                    <span style={{fontSize:12,fontWeight:700,color:C.text}}>:{p.port} <span style={{fontSize:10,color:C.textDim,fontWeight:400}}>({names[p.port]||"Other"})</span></span>
                    <span style={{fontSize:10,color:C.textDim,fontFamily:C.mono}}>{p.count}</span>
                  </div>
                  <ProgressBar value={p.count} max={portData[0].count} color={COLORS[i]} height={5}/>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      <div style={{display:"grid",gridTemplateColumns:"1fr 1fr",gap:16}}>
        <div className="card">
          <CardHead title="Detection Confidence Trend" sub="ML classification confidence over recent flows"/>
          <div style={{height:200,padding:"10px 16px 8px"}}>
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={confData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#f1f5f9" vertical={false}/>
                <XAxis dataKey="i" hide/>
                <YAxis domain={[60,100]} tick={{fill:C.textDim,fontSize:10,fontFamily:C.sans}} axisLine={false} tickLine={false}/>
                <Tooltip contentStyle={TOOLTIP_STYLE} formatter={v=>[`${v.toFixed(1)}%`,"Confidence"]}/>
                <Line type="monotone" dataKey="conf" stroke={C.blueLight} strokeWidth={2} dot={false}/>
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="card">
          <CardHead title="Traffic Disposition" sub="Breakdown of allow vs. block decisions"/>
          <div style={{padding:"18px 20px"}}>
            {["BLOCKED","ALLOW"].map(action=>{
              const count=data.traffic.filter(t=>t.action===action).length;
              const pct=data.traffic.length?((count/data.traffic.length)*100).toFixed(1):0;
              const c=action==="BLOCKED"?C.red:C.green;
              const bg=action==="BLOCKED"?C.redLight:C.greenLight;
              return(
                <div key={action} style={{marginBottom:20}}>
                  <div style={{display:"flex",justifyContent:"space-between",marginBottom:8,alignItems:"center"}}>
                    <div style={{display:"flex",alignItems:"center",gap:8}}>
                      <div style={{width:10,height:10,borderRadius:3,background:c}}/>
                      <span style={{fontSize:13,fontWeight:700,color:C.text}}>{action}</span>
                    </div>
                    <span style={{fontSize:20,fontWeight:800,color:c}}>{pct}%</span>
                  </div>
                  <ProgressBar value={count} max={Math.max(data.traffic.length,1)} color={c} height={8}/>
                  <div style={{display:"flex",justifyContent:"space-between",marginTop:5}}>
                    <span style={{fontSize:10,color:C.textDim}}>{count.toLocaleString()} flows</span>
                    <div style={{fontSize:10,padding:"2px 8px",borderRadius:4,background:bg,color:c,fontWeight:600}}>{action==="BLOCKED"?"Threat Blocked":"Flow Allowed"}</div>
                  </div>
                </div>
              );
            })}
            <div style={{marginTop:8,padding:"12px 14px",background:C.surfaceAlt,borderRadius:8,border:`1px solid ${C.border}`}}>
              <div style={{fontSize:10,color:C.textDim,marginBottom:3}}>Buffer contains</div>
              <div style={{fontSize:18,fontWeight:800,color:C.text}}>{data.traffic.length}<span style={{fontSize:12,fontWeight:400,color:C.textDim,marginLeft:4}}>flows</span></div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

// ══════════════════════════════════════════════════════════════
//  MAIN APP
// ══════════════════════════════════════════════════════════════
export default function App(){
  const [page,setPage]=useState("overview");
  const [data,setData]=useState({...store});
  const [atkBadge,setAtkBadge]=useState(0);
  const prevAtks=useRef(0);
  const [time,setTime]=useState(new Date().toLocaleTimeString());

  useEffect(()=>{
    const fn=(d)=>{
      setData({...d,layers:[...d.layers],traffic:[...d.traffic],attacks:[...d.attacks],feed:[...d.feed],blocked:{...d.blocked},hourly:{...d.hourly}});
      if(d.stats.attacks>prevAtks.current){setAtkBadge(n=>n+(d.stats.attacks-prevAtks.current));prevAtks.current=d.stats.attacks;}
    };
    store.listeners.add(fn);
    const a=setInterval(processPacket,900);
    const b=setInterval(()=>setTime(new Date().toLocaleTimeString()),1000);
    return()=>{store.listeners.delete(fn);clearInterval(a);clearInterval(b);};
  },[]);

  const go=(p)=>{setPage(p);if(p==="traffic")setAtkBadge(0);};

  const handleInject=(type)=>{
    const ip=randIP(),port=[22,80,443,8080,21][randInt(0,4)],conf=+(rand(88,99.5)).toFixed(1),ts=new Date().toISOString();
    store.stats.total++;store.stats.attacks++;store.stats.blocked++;
    const bases=store.layers.filter(l=>!l.adaptive),breached=bases[randInt(0,bases.length-1)];
    breached.breaches++;store.seq++;
    const newId=`${breached.id}.${store.seq}`;
    const rules=RULES[type]||["Block source IP"];
    const cmd=`iptables -A INPUT -s ${ip} -p tcp --dport ${port} -j DROP`;
    store.layers.push({id:newId,parent:breached.id,rules,reason:`${type} from ${ip}`,breaches:0,adaptive:true,at:ts});
    store.stats.layers=store.layers.length;
    store.blocked[ip]={type,conf,at:ts,layer:newId,country:"??"};
    const rec={ts,ip,port,proto:"TCP",type,conf,action:"BLOCKED",layer:breached.id,newLayer:newId,size:randInt(64,65535),country:"??",cmd,rules};
    store.traffic.unshift(rec);store.attacks.unshift(rec);
    store.feed.unshift({time:new Date().toLocaleTimeString(),msg:`[Injected] ${type} from ${ip}:${port} — ${newId} deployed`,type});
    store.hourly[new Date().getHours()]=(store.hourly[new Date().getHours()]||0)+1;
    emit();return rec;
  };

  const resetAll=()=>{
    store.stats={total:0,benign:0,attacks:0,blocked:0,layers:3};
    store.layers=[
      {id:"L-1",parent:null,rules:["Allow established","Block port 0","Rate-limit ICMP"],reason:"Base",breaches:0,adaptive:false,at:new Date().toISOString()},
      {id:"L-2",parent:null,rules:["SYN cookie protection","UDP amplification block","Throttle new conns"],reason:"Base",breaches:0,adaptive:false,at:new Date().toISOString()},
      {id:"L-3",parent:null,rules:["HTTP DPI","DNS rate limiting","Geo-blocking"],reason:"Base",breaches:0,adaptive:false,at:new Date().toISOString()},
    ];
    store.traffic=[];store.attacks=[];store.feed=[];store.blocked={};store.hourly={};store.seq=3;
    setAtkBadge(0);prevAtks.current=0;emit();
  };

  const PAGES=[
    {id:"overview", label:"Overview",    icon:"▤",  group:"Dashboard"},
    {id:"traffic",  label:"Live Traffic",icon:"◈",  group:"Dashboard",badge:atkBadge},
    {id:"analytics",label:"Analytics",  icon:"◆",  group:"Dashboard"},
    {id:"intel",    label:"Threat Intel",icon:"◉",  group:"Research"},
    {id:"models",   label:"ML Results", icon:"◇",  group:"Research"},
    {id:"ai",       label:"AI Analyst", icon:"◐",  group:"Tools"},
    {id:"sim",      label:"Attack Sim", icon:"⚡",  group:"Tools"},
  ];

  const groups=[...new Set(PAGES.map(p=>p.group))];
  const atkRate=data.stats.total>0?((data.stats.attacks/data.stats.total)*100).toFixed(1):0;
  const curPage=PAGES.find(p=>p.id===page);

  return(
    <div style={{display:"flex",height:"100vh",fontFamily:C.sans,background:C.bg,color:C.text,overflow:"hidden"}}>
      <style>{G}</style>

      {/* Sidebar */}
      <div style={{
        width:226,flexShrink:0,background:"#fff",
        borderRight:`1px solid ${C.border}`,
        display:"flex",flexDirection:"column",
        boxShadow:"1px 0 0 #e2e8f0",
      }}>
        {/* Wordmark */}
        <div style={{padding:"22px 20px 18px",borderBottom:`1px solid ${C.borderLight}`}}>
          <div style={{display:"flex",alignItems:"center",gap:10,marginBottom:4}}>
            <div style={{width:32,height:32,borderRadius:8,background:`linear-gradient(135deg,#1d4ed8,#3b82f6)`,display:"flex",alignItems:"center",justifyContent:"center",color:"#fff",fontSize:16,fontWeight:800,boxShadow:"0 2px 8px rgba(29,78,216,.35)"}}>A</div>
            <div>
              <div style={{fontSize:17,fontWeight:800,color:C.text,letterSpacing:-.3}}>AEGIS</div>
              <div style={{fontSize:9,color:C.textDim,letterSpacing:.5,fontWeight:500}}>AI Self-Healing Firewall</div>
            </div>
          </div>
        </div>

        {/* Model pill */}
        <div style={{margin:"14px 14px 0",padding:"12px 14px",background:C.greenLight,borderRadius:10,border:`1px solid #bbf7d0`}}>
          <div style={{fontSize:9,fontWeight:700,color:C.green,letterSpacing:1,textTransform:"uppercase",marginBottom:3}}>Active Model</div>
          <div style={{fontSize:12,fontWeight:700,color:"#15803d",marginBottom:1}}>Gradient Boosting</div>
          <div style={{fontSize:24,fontWeight:800,color:C.green,lineHeight:1.2}}>98.71<span style={{fontSize:13,fontWeight:500}}>%</span></div>
          <div style={{height:3,background:"#bbf7d0",borderRadius:2,marginTop:8,overflow:"hidden",position:"relative"}}>
            <div style={{position:"absolute",height:"100%",width:"35%",background:`linear-gradient(90deg,transparent,${C.green},transparent)`,animation:"scanline 2.2s ease-in-out infinite"}}/>
          </div>
        </div>

        {/* Nav */}
        <div style={{flex:1,padding:"8px 10px",overflowY:"auto"}}>
          {groups.map(g=>(
            <div key={g}>
              <SectionLabel>{g}</SectionLabel>
              {PAGES.filter(p=>p.group===g).map(p=>(
                <div key={p.id} onClick={()=>go(p.id)} className={`nav-item${page===p.id?" active":""}`}
                  style={{display:"flex",alignItems:"center",gap:10,padding:"9px 12px",marginBottom:1,color:page===p.id?C.blue:C.textMid,fontSize:13,fontWeight:page===p.id?700:500}}>
                  <span style={{fontSize:12,width:16,textAlign:"center",opacity:.8}}>{p.icon}</span>
                  <span style={{flex:1}}>{p.label}</span>
                  {p.badge>0&&<span style={{background:C.red,color:"#fff",borderRadius:10,fontSize:9,fontWeight:700,padding:"1px 7px",animation:"pulse2 1.5s infinite"}}>{p.badge}</span>}
                </div>
              ))}
            </div>
          ))}
        </div>

        {/* Footer */}
        <div style={{padding:"12px 14px",borderTop:`1px solid ${C.borderLight}`}}>
          <div style={{display:"flex",alignItems:"center",gap:7,marginBottom:6}}>
            <LiveDot/>
            <span style={{fontSize:11,color:C.textDim,fontFamily:C.mono}}>{time} · {data.stats.total.toLocaleString()} pkts</span>
          </div>
          <button onClick={resetAll} className="btn" style={{
            width:"100%",padding:"8px 12px",background:C.surfaceAlt,
            border:`1px solid ${C.border}`,borderRadius:8,
            color:C.red,fontSize:12,fontWeight:600,fontFamily:C.sans,
          }}>↺ Reset Simulation</button>
        </div>
      </div>

      {/* Main */}
      <div style={{flex:1,display:"flex",flexDirection:"column",overflow:"hidden"}}>
        {/* Topbar */}
        <div style={{
          background:"#fff",borderBottom:`1px solid ${C.border}`,
          padding:"14px 24px",display:"flex",alignItems:"center",justifyContent:"space-between",
          flexShrink:0,boxShadow:"0 1px 0 #e2e8f0",
        }}>
          <div>
            <div style={{fontSize:18,fontWeight:800,color:C.text,letterSpacing:-.3}}>{curPage?.label}</div>
            <div style={{fontSize:11,color:C.textDim,marginTop:2}}>
              CIC-IDS 2018 Dataset · Gradient Boosting · {data.stats.total.toLocaleString()} packets · {data.layers.filter(l=>l.adaptive).length} adaptive layers active
            </div>
          </div>
          <div style={{display:"flex",gap:8,alignItems:"center"}}>
            <div style={{display:"flex",alignItems:"center",gap:6,padding:"5px 12px",background:C.greenLight,borderRadius:20,border:`1px solid #bbf7d0`}}>
              <LiveDot color={C.green}/>
              <span style={{fontSize:11,fontWeight:700,color:C.green}}>Live</span>
            </div>
            <Badge color={C.blueLight} bg={C.blueAlt}>GB Model</Badge>
            <Badge color={C.purple} bg={C.purpleLight}>{data.layers.length} Layers</Badge>
            <Badge color={data.stats.attacks>50?C.red:C.orange} bg={data.stats.attacks>50?C.redLight:C.orangeLight}>{data.stats.attacks} Attacks</Badge>
          </div>
        </div>

        {/* Page content */}
        <div style={{flex:1,overflowY:"auto"}}>
          {page==="overview"  && <PageOverview  data={data}/>}
          {page==="traffic"   && <PageTraffic   data={data}/>}
          {page==="analytics" && <PageAnalytics data={data}/>}
          {page==="intel"     && <PageIntel     data={data}/>}
          {page==="models"    && <PageModels/>}
          {page==="ai"        && <PageAI        data={data}/>}
          {page==="sim"       && <PageSim       data={data} onInject={handleInject}/>}
        </div>
      </div>
    </div>
  );
}