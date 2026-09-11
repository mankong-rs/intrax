pub const PAGE: &str = r#"<!doctype html>
<html><head><meta charset="utf-8"><title>intrax dashboard</title>
<style>
 body{font-family:system-ui;margin:24px;background:#10151b;color:#e6edf3}
 table{border-collapse:collapse;margin-bottom:28px}
 th,td{padding:6px 16px;border-bottom:1px solid #2b3540;text-align:left;font-variant-numeric:tabular-nums}
 th{color:#79b8ff;font-weight:600}
 h1,h2{color:#79b8ff} h1 span{color:#e6edf3;font-size:0.7em}
 canvas{background:#0b0f13;border:1px solid #2b3540}
 .err{color:#f88}
</style></head><body>
<h1>intrax <span id="flows"></span></h1>
<h2>tunnels</h2>
<table id="tunnels"><thead><tr><th>id</th><th>active</th><th>total</th><th>egress</th><th>ingress</th><th>egress/s</th><th>ingress/s</th><th>errors</th><th>quota</th><th>used</th><th>remaining</th><th>limited</th></tr></thead><tbody></tbody></table>
<h2>clients</h2>
<table id="clients"><thead><tr><th>id</th><th>active</th><th>total</th><th>egress</th><th>ingress</th><th>egress/s</th><th>ingress/s</th><th>errors</th></tr></thead><tbody></tbody></table>
<h2>cumulative traffic</h2>
<canvas id="chart" width="860" height="220"></canvas>
<script>
function fill(id,items,keys){const tb=document.querySelector('#'+id+' tbody');tb.innerHTML='';
 for(const it of items){const tr=document.createElement('tr');
  for(const k of keys){const td=document.createElement('td');td.textContent=String(it[k]);tr.appendChild(td);}
  tb.appendChild(tr);}}
function drawChart(hist){const cv=document.getElementById('chart'),ctx=cv.getContext('2d');
 ctx.clearRect(0,0,cv.width,cv.height);if(hist.length<2)return;
 const max=Math.max(1,...hist.map(p=>p.bytes_egress+p.bytes_ingress));
 for(const pair of [['bytes_egress','#4ad'],['bytes_ingress','#fa6']]){
  ctx.strokeStyle=pair[1];ctx.beginPath();
  hist.forEach((p,i)=>{const x=i/(hist.length-1)*cv.width;
   const y=cv.height-p[pair[0]]/max*(cv.height-12)-6;i?ctx.lineTo(x,y):ctx.moveTo(x,y);});
  ctx.stroke();}
 ctx.fillStyle='#556';ctx.font='11px monospace';
 ctx.fillText('max '+max,6,12);}
fetch('/api/v1/history').then(r=>r.json()).then(drawChart);
setInterval(()=>fetch('/api/v1/history').then(r=>r.json()).then(drawChart),5000);
const ws=new WebSocket((location.protocol==='https:'?'wss://':'ws://')+location.host+'/ws');
ws.onmessage=e=>{const s=JSON.parse(e.data);
 fill('tunnels',s.tunnels,['id','active_flows','total_flows','bytes_egress','bytes_ingress','egress_bps','ingress_bps','errors','daily_quota','used_today','remaining','limited']);
 fill('clients',s.clients,['id','active_flows','total_flows','bytes_egress','bytes_ingress','egress_bps','ingress_bps','errors']);
 document.getElementById('flows').textContent='— active flows '+s.total_active_flows;};
ws.onerror=()=>document.getElementById('flows').textContent='— ws error';
</script></body></html>"#;
