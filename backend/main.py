from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import hashlib, math, re
from collections import Counter

app = FastAPI(title="SentinelScan Analysis API", version="1.0.0")
# Restrict origins before production: set ALLOWED_ORIGIN env var to your Netlify domain.
import os
origin = os.getenv("ALLOWED_ORIGIN", "*")
app.add_middleware(CORSMiddleware, allow_origins=[origin], allow_credentials=False, allow_methods=["GET","POST"], allow_headers=["*"])
MAX_BYTES = 25 * 1024 * 1024
RULES = [
 (r'discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+', 'Discord Webhook bağlantısı', 'Kritik', 'Ağ / Veri Sızdırma', 40),
 (r'api\.telegram\.org/bot\d+:[A-Za-z0-9_-]+', 'Telegram Bot API anahtarı/URL deseni', 'Kritik', 'Ağ / Veri Sızdırma', 40),
 (r'(certutil.*-urlcache|Invoke-WebRequest|DownloadString|DownloadFile|bitsadmin)', 'Uzak dosya indirme komutu', 'Yüksek', 'Ağ / Veri Sızdırma', 25),
 (r'(ExecutionPolicy\s+Bypass|Set-MpPreference.*DisableRealtimeMonitoring)', 'Güvenlik ayarını azaltma / bypass ifadesi', 'Yüksek', 'Sistem Müdahalesi', 30),
 (r'(CurrentVersion\\Run|schtasks\s+/create|Startup)', 'Olası kalıcılık mekanizması', 'Orta', 'Kalıcılık', 20),
 (r'(base64\.b64decode|FromBase64String|\beval\s*\(|exec\s*\()', 'Kod çözme veya dinamik çalıştırma ifadesi', 'Orta', 'Gizlenme / Obfuscation', 15),
 (r'(keylog|password|credential|cookie|token)', 'Hassas veri/kimlik bilgisi anahtar kelimesi', 'Orta', 'Ağ / Veri Sızdırma', 10),
]
def entropy(data: bytes) -> float:
 if not data: return 0.0
 counts=Counter(data); n=len(data)
 return round(-sum((c/n)*math.log2(c/n) for c in counts.values()), 3)
def scan(data: bytes, name: str, mime: str):
 sha=hashlib.sha256(data).hexdigest(); ent=entropy(data)
 text=data.decode('utf-8','replace') if (mime.startswith('text/') or re.search(r'\.(bat|cmd|ps1|py|js|vbs|txt|json|html|xml|sh|php|ini|log)$',name,re.I)) else ''.join(chr(b) if 32<=b<=126 else '\n' for b in data[:200000])
 findings=[]; scores={'Ağ / Veri Sızdırma':0,'Kalıcılık':0,'Gizlenme / Obfuscation':0,'Sistem Müdahalesi':0}; total=0
 for line_no,line in enumerate(text.splitlines(),1):
  for pattern,title,severity,category,score in RULES:
   if re.search(pattern,line,re.I):
    findings.append({'line':line_no,'content':line.strip()[:220],'ruleId':'server_rule','category':category,'severity':severity,'title':title,'desc':'Sunucu tarafındaki sezgisel kural eşleşmesi. Tek başına kesin zararlı yazılım kanıtı değildir.','score':score})
    scores[category]=min(100,scores[category]+score); total+=score
 if ent>7.2: total+=20; scores['Gizlenme / Obfuscation']=min(100,scores['Gizlenme / Obfuscation']+35)
 raw=text.encode('utf-8')
 hex_dump='\n'.join(f'{i:08X}  '+ ' '.join(f'{b:02X}' for b in data[i:i+16]) for i in range(0,min(len(data),512),16))
 return {'name':name,'type':mime or 'application/octet-stream','size':len(data),'sha256':sha,'entropy':ent,'score':min(100,total),'isText':True,'lines':text.splitlines(),'findings':findings,'categoryScores':scores,'hexDump':hex_dump,'analysisMode':'Server-side heuristic (not antivirus engine scan)'}
class TextRequest(BaseModel): name: str='pasted-script.txt'; text: str
@app.get('/api/health')
def health(): return {'status':'ok','service':'SentinelScan API'}
@app.post('/api/analyze/text')
def analyze_text(req: TextRequest):
 data=req.text.encode('utf-8')
 if len(data)>MAX_BYTES: raise HTTPException(413,'Metin 25 MB sınırını aşıyor.')
 return scan(data,req.name,'text/x-script')
@app.post('/api/analyze/file')
async def analyze_file(file: UploadFile=File(...)):
 data=await file.read(MAX_BYTES+1)
 if len(data)>MAX_BYTES: raise HTTPException(413,'Dosya 25 MB sınırını aşıyor.')
 return scan(data,file.filename or 'upload.bin',file.content_type or 'application/octet-stream')
