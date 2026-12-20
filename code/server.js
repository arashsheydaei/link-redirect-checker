/* Optional redirect resolver. It never serves fetched content or follows local/private IPs. */
const http=require('node:http'),https=require('node:https'),dns=require('node:dns').promises,net=require('node:net'),fs=require('node:fs'),path=require('node:path');
const {inspect}=require('./analyzer');
const base=__dirname, port=Number(process.env.PORT||8788);
function publicIP(ip) {
  const version=net.isIP(ip);
  if(version===4){const a=ip.split('.').map(Number);return !(a[0]===0||a[0]===10||a[0]===127||a[0]>=224||a[0]===169&&a[1]===254||a[0]===172&&a[1]>=16&&a[1]<=31||a[0]===192&&a[1]===168||a[0]===100&&a[1]>=64&&a[1]<=127||a[0]===192&&a[1]===0||a[0]===198&&[18,19].includes(a[1])||a[0]===198&&a[1]===51&&a[2]===100||a[0]===203&&a[1]===0&&a[2]===113);
  }
  if(version===6){const s=ip.toLowerCase();if(s.startsWith('::ffff:'))return publicIP(s.slice(7));return !(s==='::'||s==='::1'||s.startsWith('fe80:')||s.startsWith('fc')||s.startsWith('fd')||s.startsWith('ff')||s.startsWith('2001:db8:'))}
  return false;
}
async function resolveHost(host){const records=await dns.lookup(host,{all:true,verbatim:true});if(!records.length||records.some(r=>!publicIP(r.address)))throw Error('آدرس خصوصی یا محلی قابل بررسی نیست.');return records[0];}
async function oneHop(value){
  const url=new URL(value);if(!['http:','https:'].includes(url.protocol)||url.username||url.password)throw Error('ساختار مقصد مجاز نیست.');
  if(url.port&&!['80','443'].includes(url.port))throw Error('این پورت برای بررسی آنلاین مجاز نیست.');
  const ip=await resolveHost(url.hostname);
  return new Promise((resolve,reject)=>{
    const transport=url.protocol==='https:'?https:http;
    const request=transport.request({protocol:url.protocol,hostname:ip.address,port:url.port||undefined,path:url.pathname+url.search,servername:url.hostname,method:'HEAD',headers:{host:url.host,'user-agent':'LinkLens/1.0 (+URL redirect inspection)','accept':'*/*'},timeout:4500},res=>{res.destroy();resolve({status:res.statusCode,location:res.headers.location||null});});
    request.on('timeout',()=>request.destroy(Error('زمان بررسی تمام شد.')));request.on('error',reject);request.end();
  });
}
async function trace(value){const start=inspect(value);if(start.error)throw Error(start.error);let current=start.normalized;const hops=[],seen=new Set();
  for(let i=0;i<6;i++){
    if(seen.has(current))throw Error('حلقهٔ تغییرمسیر پیدا شد.');seen.add(current);
    const result=await oneHop(current);hops.push({url:current,status:result.status});
    if(![301,302,303,307,308].includes(result.status)||!result.location)return {hops,final:current,complete:true};
    current=new URL(result.location,current).href;
    const parsed=inspect(current);if(parsed.error)throw Error('تغییرمسیر به آدرس غیرمجاز رسید.');
  }
  return {hops,final:current,complete:false};
}
const types={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8'};
http.createServer(async(req,res)=>{
  res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Cache-Control','no-store');
  if(req.method==='POST'&&['/api/trace','/trace.php'].includes(req.url)){
    let body='';req.on('data',c=>{body+=c;if(body.length>4096)req.destroy();});req.on('end',async()=>{try{const data=JSON.parse(body);const result=await trace(data.url);res.writeHead(200,{'Content-Type':'application/json; charset=utf-8'});res.end(JSON.stringify(result));}catch(e){res.writeHead(400,{'Content-Type':'application/json; charset=utf-8'});res.end(JSON.stringify({error:e.message}));}});return;
  }
  if(req.method!=='GET'){res.writeHead(405);return res.end();}
  const name=req.url==='/'?'index.html':decodeURIComponent(req.url.slice(1).split('?')[0]);
  if(!['index.html','style.css','analyzer.js','app.js'].includes(name)){res.writeHead(404);return res.end('Not found');}
  fs.readFile(path.join(base,name),(err,buffer)=>{if(err){res.writeHead(404);return res.end();}res.writeHead(200,{'Content-Type':types[path.extname(name)]});res.end(buffer)});
}).listen(port,'127.0.0.1',()=>console.log(`LinkLens: http://127.0.0.1:${port}`));
module.exports={publicIP,trace};
