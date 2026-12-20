<?php
declare(strict_types=1);
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
function fail(string $message, int $status=400): void { http_response_code($status); echo json_encode(['error'=>$message], JSON_UNESCAPED_UNICODE); exit; }
if ($_SERVER['REQUEST_METHOD'] !== 'POST') fail('روش درخواست مجاز نیست.',405);
if (!function_exists('curl_init')) fail('افزونهٔ cURL روی این هاست فعال نیست.',503);
$raw=file_get_contents('php://input',false,null,0,4097);
if ($raw === false || strlen($raw)>4096) fail('درخواست بیش از حد بزرگ است.');
$data=json_decode($raw,true);
if (!is_array($data) || !isset($data['url']) || !is_string($data['url'])) fail('لینک معتبر نیست.');
$current=trim($data['url']);
if (strlen($current)>2048 || $current==='') fail('لینک معتبر نیست.');
function public_host(string $host, int $port): array {
    if ($port!==80 && $port!==443) fail('پورت مقصد مجاز نیست.');
    $host=trim($host,'[]');
    $records=[];
    if (filter_var($host,FILTER_VALIDATE_IP)) $records[]=$host;
    else {
        foreach (dns_get_record($host,DNS_A|DNS_AAAA) ?: [] as $r) {
            if (isset($r['ip'])) $records[]=$r['ip'];
            if (isset($r['ipv6'])) $records[]=$r['ipv6'];
        }
    }
    if (!$records) fail('دامنه پیدا نشد.');
    foreach ($records as $ip) {
        if (!filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_NO_PRIV_RANGE|FILTER_FLAG_NO_RES_RANGE)) fail('آدرس خصوصی یا محلی قابل بررسی نیست.');
    }
    return $records;
}
function one_hop(string $address): array {
    $p=parse_url($address);
    if (!is_array($p) || !isset($p['scheme'],$p['host']) || !in_array(strtolower($p['scheme']),['http','https'],true) || isset($p['user']) || isset($p['pass'])) fail('ساختار مقصد مجاز نیست.');
    $port=$p['port'] ?? (strtolower($p['scheme'])==='https' ? 443 : 80);
    $addresses=public_host($p['host'],$port);$lastError='اتصال برقرار نشد.';
    foreach (array_slice($addresses,0,4) as $ip) {
        $pin=$p['host'].':'.$port.':'.(str_contains($ip,':')?'['.$ip.']':$ip);
        $headers=[];$ch=curl_init($address);
        curl_setopt_array($ch,[CURLOPT_NOBODY=>true,CURLOPT_RETURNTRANSFER=>true,CURLOPT_FOLLOWLOCATION=>false,CURLOPT_CONNECTTIMEOUT=>4,CURLOPT_TIMEOUT=>7,CURLOPT_MAXREDIRS=>0,CURLOPT_RESOLVE=>[$pin],CURLOPT_USERAGENT=>'LinkLens/1.0 (+URL redirect inspection)',CURLOPT_PROTOCOLS=>CURLPROTO_HTTP|CURLPROTO_HTTPS,CURLOPT_HEADERFUNCTION=>function($ch,$line) use (&$headers){if (stripos($line,'Location:')===0) $headers['location']=trim(substr($line,9));return strlen($line);}]);
        curl_exec($ch);
        if (curl_errno($ch)) {$lastError=curl_error($ch);curl_close($ch);continue;}
        $code=(int)curl_getinfo($ch,CURLINFO_RESPONSE_CODE);curl_close($ch);
        return ['status'=>$code,'location'=>$headers['location'] ?? null];
    }
    fail('بررسی آنلاین انجام نشد: '.$lastError);
}
function absolute_location(string $base,string $location): string {
    if (preg_match('~^https?://~i',$location)) return $location;
    $p=parse_url($base);if (!is_array($p)||!isset($p['scheme'],$p['host'])) fail('تغییرمسیر نامعتبر است.');
    if (str_starts_with($location,'//')) return $p['scheme'].':'.$location;
    $origin=$p['scheme'].'://'.$p['host'].(isset($p['port'])?':'.$p['port']:'');
    if (str_starts_with($location,'/')) return $origin.$location;
    $path=$p['path'] ?? '/';$dir=substr($path,0,(int)strrpos($path,'/')+1);
    return $origin.$dir.$location;
}
$hops=[];$seen=[];$complete=false;
for ($i=0;$i<6;$i++) {
    if (isset($seen[$current])) fail('حلقهٔ تغییرمسیر پیدا شد.');$seen[$current]=true;
    $result=one_hop($current);$hops[]=['url'=>$current,'status'=>$result['status']];
    if (!in_array($result['status'],[301,302,303,307,308],true) || !$result['location']) {$complete=true;break;}
    $current=absolute_location($current,$result['location']);
}
echo json_encode(['hops'=>$hops,'final'=>$current,'complete'=>$complete],JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES);
