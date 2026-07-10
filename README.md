# Identity Demo

Aplikasi demo untuk menampilkan alur login dengan SSO, AD/LDAP, dan password biasa.

## Struktur proyek

- app/ : server Flask dan logika backend
- static/ : file CSS dan JavaScript frontend
- templates/ : halaman HTML
- tests/ : uji sederhana

## Jalankan secara lokal

```bash
cd Identity-demo
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 app/server.py --port 3001
```

Akses:
- http://127.0.0.1:3001/
- http://127.0.0.1:3001/api/config

## Jalankan dengan Docker

```bash
docker compose up --build
```

Akses:
- http://localhost:3001/

## Akun demo

- Email: admin@demo.com
- Password: Demo123!
