
import os
import re
import math
import hashlib
import mimetypes

from pathlib import Path
from collections import Counter

from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

app = FastAPI(
    title="SentinelScan Analysis API",
    description="SentinelScan heuristic file analysis service",
    version="1.1.0"
)

# CORS
origins = [
    x.strip()
    for x in os.getenv("ALLOWED_ORIGIN", "*").split(",")
    if x.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["*"]
)

MAX_BYTES = 25 * 1024 * 1024
MAX_LINES = 10000
MAX_FINDINGS = 2000

RULES = [
    (
        r'discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+',
        'Discord Webhook bağlantısı',
        'Kritik',
        'Ağ / Veri Sızdırma',
        40
    ),
    (
        r'api\.telegram\.org/bot\d+:[A-Za-z0-9_-]+',
        'Telegram Bot API anahtarı/URL deseni',
        'Kritik',
        'Ağ / Veri Sızdırma',
        40
    ),
    (
        r'(certutil.*-urlcache|Invoke-WebRequest|DownloadString|DownloadFile|bitsadmin)',
        'Uzak dosya indirme komutu',
        'Yüksek',
        'Ağ / Veri Sızdırma',
        25
    ),
    (
        r'(ExecutionPolicy\s+Bypass|Set-MpPreference.*DisableRealtimeMonitoring)',
        'Güvenlik ayarını azaltma / bypass ifadesi',
        'Yüksek',
        'Sistem Müdahalesi',
        30
    ),
    (
        r'(CurrentVersion\\Run|schtasks\s+/create|Startup)',
        'Olası kalıcılık mekanizması',
        'Orta',
        'Kalıcılık',
        20
    ),
    (
        r'(base64\.b64decode|FromBase64String|\beval\s*\(|exec\s*\()',
        'Kod çözme veya dinamik çalıştırma ifadesi',
        'Orta',
        'Gizlenme / Obfuscation',
        15
    ),
    (
        r'(keylog|password|credential|cookie|token)',
        'Hassas veri/kimlik bilgisi anahtar kelimesi',
        'Orta',
        'Ağ / Veri Sızdırma',
        10
    ),
]


def entropy(data: bytes) -> float:
    if not data:
        return 0.0

    counts = Counter(data)
    n = len(data)

    return round(
        -sum((c / n) * math.log2(c / n) for c in counts.values()),
        3
    )


def safe_filename(name: str) -> str:
    name = Path(name or "upload.bin").name
    name = re.sub(r'[^\w.\- ]', '_', name)
    return name[:200] or "upload.bin"


def scan(data: bytes, name: str, mime: str):
    sha = hashlib.sha256(data).hexdigest()
    ent = entropy(data)

    text_extensions = (
        '.bat', '.cmd', '.ps1', '.py', '.js',
        '.vbs', '.txt', '.json', '.html', '.xml',
        '.sh', '.php', '.ini', '.log', '.yml',
        '.yaml', '.css', '.sql', '.java', '.kt'
    )

    is_text = (
        mime.startswith('text/')
        or Path(name).suffix.lower() in text_extensions
    )

    if is_text:
        text = data.decode('utf-8', 'replace')
    else:
        text = ''.join(
            chr(b) if 32 <= b <= 126 else '\n'
            for b in data[:200000]
        )

    findings = []

    scores = {
        'Ağ / Veri Sızdırma': 0,
        'Kalıcılık': 0,
        'Gizlenme / Obfuscation': 0,
        'Sistem Müdahalesi': 0
    }

    total = 0

    for line_no, line in enumerate(text.splitlines(), 1):
        for pattern, title, severity, category, score in RULES:
            if re.search(pattern, line, re.I):
                if len(findings) < MAX_FINDINGS:
                    findings.append({
                        'line': line_no,
                        'content': line.strip()[:220],
                        'ruleId': 'server_rule',
                        'category': category,
                        'severity': severity,
                        'title': title,
                        'desc': (
                            'Sezgisel kural eşleşmesi. '
                            'Tek başına kesin zararlı yazılım kanıtı değildir.'
                        ),
                        'score': score
                    })

                scores[category] = min(
                    100,
                    scores[category] + score
                )

                total += score

    if ent > 7.2:
        total += 20
        scores['Gizlenme / Obfuscation'] = min(
            100,
            scores['Gizlenme / Obfuscation'] + 35
        )

    lines = text.splitlines()

    hex_dump = '\n'.join(
        f'{i:08X}  ' + ' '.join(
            f'{b:02X}' for b in data[i:i + 16]
        )
        for i in range(0, min(len(data), 512), 16)
    )

    return {
        'name': name,
        'type': mime or 'application/octet-stream',
        'size': len(data),
        'sha256': sha,
        'entropy': ent,
        'score': min(100, total),
        'isText': is_text,
        'lines': lines[:MAX_LINES],
        'linesTruncated': len(lines) > MAX_LINES,
        'findings': findings,
        'findingsTruncated': len(findings) >= MAX_FINDINGS,
        'categoryScores': scores,
        'hexDump': hex_dump,
        'analysisMode': 'Server-side heuristic analysis',
        'disclaimer': (
            'Bu analiz sezgiseldir. Sonuçlar kesin antivirüs '
            'tespiti veya güvenlik garantisi değildir.'
        )
    }


class TextRequest(BaseModel):
    name: str = Field(
        default='pasted-script.txt',
        max_length=200
    )
    text: str


@app.get("/")
def home():
    return {
        'name': 'SentinelScan',
        'status': 'online',
        'version': '1.1.0',
        'docs': '/docs',
        'health': '/api/health'
    }


@app.get("/api/health")
def health():
    return {
        'status': 'ok',
        'service': 'SentinelScan API'
    }


@app.post("/api/analyze/text")
def analyze_text(req: TextRequest):
    data = req.text.encode('utf-8')

    if len(data) > MAX_BYTES:
        raise HTTPException(
            status_code=413,
            detail='Metin 25 MB sınırını aşıyor.'
        )

    return scan(
        data,
        safe_filename(req.name),
        'text/x-script'
    )


@app.post("/api/analyze/file")
async def analyze_file(file: UploadFile = File(...)):
    try:
        data = await file.read(MAX_BYTES + 1)

        if len(data) > MAX_BYTES:
            raise HTTPException(
                status_code=413,
                detail='Dosya 25 MB sınırını aşıyor.'
            )

        name = safe_filename(file.filename)

        mime = (
            file.content_type
            or mimetypes.guess_type(name)[0]
            or 'application/octet-stream'
        )

        return scan(data, name, mime)

    finally:
        await file.close()
