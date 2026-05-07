#!/usr/bin/env python3
import base64, hashlib, secrets, os, time, json
from datetime import datetime, timedelta
from typing import Optional, List
from collections import defaultdict

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, Depends, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import JSONResponse, StreamingResponse
from jose import jwt
from passlib.context import CryptContext
from sqlalchemy import create_engine, Column, Integer, String, Float, DateTime, Boolean, ForeignKey, Text, func
from sqlalchemy.orm import declarative_base, sessionmaker, relationship, Session
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

load_dotenv()

# Config
BASE_URL        = os.getenv("BASE_URL", "https://api.lkeap.cloud.tencent.com/plan/v3")
SECRET_KEY      = os.getenv("SECRET_KEY", secrets.token_urlsafe(48))
ALGORITHM       = "HS256"
DB_URL          = "sqlite:///./ai_proxy.db"
ALLOWED_ORIGINS = [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "").split(",") if o.strip()]
INVITE_CODE     = os.getenv("INVITE_CODE", "")
ADMIN_EMAILS    = [e.strip().lower() for e in os.getenv("ADMIN_EMAILS", "").split(",") if e.strip()]
RATE_LIMIT_PMT  = int(os.getenv("RATE_LIMIT_PER_MINUTE", "60"))

# Fernet encryption for customer keys
def _get_fernet():
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b"ai_proxy_customer_key_v1", iterations=100000)
    key = base64.urlsafe_b64encode(kdf.derive(SECRET_KEY.encode()))
    return Fernet(key)

def encrypt_key(raw_key: str) -> str:
    f = _get_fernet()
    return f.encrypt(raw_key.encode()).decode()

def decrypt_key(encrypted: str) -> str:
    f = _get_fernet()
    return f.decrypt(encrypted.encode()).decode()

limiter = Limiter(key_func=get_remote_address)
engine  = create_engine(DB_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# Models
class User(Base):
    __tablename__ = "users"
    id           = Column(Integer, primary_key=True)
    email        = Column(String(255), unique=True, nullable=False)
    password_hash= Column(String(255), nullable=False)
    balance      = Column(Float, default=10.0)
    is_admin     = Column(Boolean, default=False)
    created_at   = Column(DateTime, default=datetime.now)
    api_keys     = relationship("APIKey", back_populates="user")

class APIKey(Base):
    __tablename__ = "api_keys"
    id           = Column(Integer, primary_key=True)
    user_id      = Column(Integer, ForeignKey("users.id"))
    key_hash     = Column(String(64), unique=True, nullable=False)
    key_prefix   = Column(String(12), nullable=False)
    active       = Column(Boolean, default=True)
    created_at   = Column(DateTime, default=datetime.now)
    user         = relationship("User", back_populates="api_keys")

class UpstreamKey(Base):
    __tablename__ = "upstream_keys"
    id            = Column(Integer, primary_key=True)
    name          = Column(String(100), nullable=False)
    api_key       = Column(String(255), nullable=False)
    base_url      = Column(String(255), default=BASE_URL)
    models        = Column(Text, default="")
    auth_type     = Column(String(20), default="bearer")  # bearer or basic
    active        = Column(Boolean, default=True)
    created_at    = Column(DateTime, default=datetime.now)
    updated_at    = Column(DateTime, default=datetime.utcnow, onupdate=datetime.now)

class CustomerKey(Base):
    __tablename__ = "customer_keys"
    id            = Column(Integer, primary_key=True)
    key_hash      = Column(String(64), unique=True, nullable=False)
    key_prefix    = Column(String(12), nullable=False)
    name          = Column(String(100), default="")
    active        = Column(Boolean, default=True)
    expires_at    = Column(DateTime, nullable=True)
    created_at    = Column(DateTime, default=datetime.now)
    key_raw_encrypted = Column(Text, nullable=True)

class UsageLog(Base):
    __tablename__ = "usage_logs"
    id             = Column(Integer, primary_key=True)
    user_id        = Column(Integer, nullable=True)
    api_key_id     = Column(Integer, nullable=True)
    customer_key_id= Column(Integer, nullable=True)
    model          = Column(String(50), nullable=False)
    input_tokens   = Column(Integer, default=0)
    output_tokens  = Column(Integer, default=0)
    cost           = Column(Float, default=0.0)
    request_content= Column(Text, nullable=True)
    response_content= Column(Text, nullable=True)
    created_at     = Column(DateTime, default=datetime.now)

Base.metadata.create_all(bind=engine)

def make_api_key():
    raw = "sk-" + secrets.token_urlsafe(24)
    khash = hashlib.sha256(raw.encode()).hexdigest()
    kprefix = raw[:12]
    return raw, khash, kprefix

def get_user_by_key(request: Request, db: Session):
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(401, "Missing API key")
    token = auth[7:]
    
    # If token starts with sk-, it's a customer key (direct auth)
    if token.startswith("sk-"):
        khash = hashlib.sha256(token.encode()).hexdigest()
        k = db.query(CustomerKey).filter(CustomerKey.key_hash == khash, CustomerKey.active == True).first()
        if not k:
            raise HTTPException(401, "Invalid API key")
        if k.expires_at and k.expires_at < datetime.now():
            raise HTTPException(401, "API key expired")
        return None, k
    
    # Otherwise treat as JWT (admin login token)
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = payload.get("sub")
        is_customer_key = payload.get("customer", False)
        if is_customer_key:
            khash = payload.get("hash")
            k = db.query(CustomerKey).filter(CustomerKey.key_hash == khash, CustomerKey.active == True).first()
            if not k:
                raise HTTPException(401, "Invalid API key")
            if k.expires_at and k.expires_at < datetime.now():
                raise HTTPException(401, "API key expired")
            return None, k
        else:
            user = db.query(User).get(int(user_id))
            if not user:
                raise HTTPException(401, "Invalid user")
            return user, None
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "Token expired")
    except Exception:
        raise HTTPException(401, "Invalid token")

def get_admin_user(request: Request, db: Session = Depends(get_db)):
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(401, "Missing token")
    token = auth[7:]
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        if not payload.get("is_admin"):
            raise HTTPException(403, "Admin required")
        return db.query(User).get(int(payload.get("sub")))
    except jwt.ExpiredSignatureError:
        raise HTTPException(401, "Token expired")
    except Exception:
        raise HTTPException(401, "Invalid token")

def get_current_user(request: Request, db: Session = Depends(get_db)):
    user, k = get_user_by_key(request, db)
    if k:
        return None
    return user

async def proxy_request(path: str, body: dict, upstream_key: str = None, base_url: str = None, auth_type: str = "bearer") -> tuple:
    if upstream_key is None:
        upstream_key = os.getenv("API_KEY", "")
    if base_url is None:
        base_url = BASE_URL
    url = base_url + path
    if auth_type == "basic":
        headers = {"Authorization": f"Basic {upstream_key}", "Content-Type": "application/json"}
    else:
        headers = {"Authorization": f"Bearer {upstream_key}", "Content-Type": "application/json"}
    try:
        async with httpx.AsyncClient(timeout=60.0) as client:
            resp = await client.post(url, json=body, headers=headers)
            return resp.json(), resp.status_code
    except Exception as e:
        return {"error": {"message": str(e)}}, 500

def get_upstream_key_for_model(model: str, db: Session):
    keys = db.query(UpstreamKey).filter(UpstreamKey.active == True).all()
    for k in keys:
        if k.models:
            model_list = [m.strip() for m in k.models.split(",")]
            if model in model_list:
                return k.api_key, k.base_url, getattr(k, "auth_type", "bearer") or "bearer"
    # Fallback to first active key
    if keys:
        return keys[0].api_key, keys[0].base_url, getattr(keys[0], "auth_type", "bearer") or "bearer"
    raise HTTPException(503, "No upstream key available")

app = FastAPI()
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS or ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

import os

def read_html(name: str):
    path = os.path.join(os.path.dirname(__file__), name)
    if os.path.exists(path):
        with open(path) as f:
            return f.read()
    return None

@app.middleware("http")
async def static_pages(request: Request, call_next):
    path = request.url.path
    
    # Root path -> login page
    if path == "/" or path == "/index":
        html = read_html("login.html")
        if html:
            from fastapi.responses import HTMLResponse
            return HTMLResponse(content=html)
    
    # /login -> admin
    if path == "/login":
        from fastapi.responses import RedirectResponse
        return RedirectResponse(url="/admin/", status_code=302)
    
    # /admin-ui -> /admin/ (backward compat)
    if path == "/admin-ui":
        from fastapi.responses import RedirectResponse
        return RedirectResponse(url="/admin/", status_code=302)
    
    # /admin/ -> admin UI
    if path == "/admin/" or path == "/admin/index.html":
        html = read_html("admin/index.html")
        if html:
            from fastapi.responses import HTMLResponse
            return HTMLResponse(content=html)
        return JSONResponse({"detail": "Admin UI not found"}, status_code=404)
    
    return await call_next(request)

@app.get("/health")
async def health():
    return {"status": "ok"}

@app.get("/models")
async def get_models_public():
    models = ["hy3-preview-2025-05", "claude-sonnet-4-20250501", "gemini-2-2025-05"]
    return {"models": models}

@app.post("/auth/register")
async def register(email: str, password: str, invite_code: str = "", db: Session = Depends(get_db)):
    if INVITE_CODE and invite_code != INVITE_CODE:
        raise HTTPException(400, "Invalid invite code")
    if db.query(User).filter(User.email == email).first():
        raise HTTPException(400, "Email already registered")
    user = User(email=email, password_hash=pwd_ctx.hash(password))
    db.add(user); db.commit()
    return {"msg": "registered"}

@app.post("/auth/login")
async def login(request: Request, db: Session = Depends(get_db)):
    body = await request.json()
    email = body.get("email", "")
    password = body.get("password", "")
    user = db.query(User).filter(User.email == email).first()
    if not user or not pwd_ctx.verify(password, user.password_hash):
        raise HTTPException(401, "Invalid credentials")
    token = jwt.encode({
        "sub": str(user.id),
        "email": user.email,
        "is_admin": user.is_admin,
        "exp": datetime.now() + timedelta(days=30)
    }, SECRET_KEY, algorithm=ALGORITHM)
    return {"access_token": token, "token_type": "bearer", "is_admin": user.is_admin}

@app.get("/auth/me")
async def get_me(request: Request, db: Session = Depends(get_db)):
    user, k = get_user_by_key(request, db)
    if k:
        return {"type": "customer_key", "name": k.name, "prefix": k.key_prefix}
    return {"type": "user", "email": user.email, "is_admin": user.is_admin, "balance": user.balance}

@app.post("/auth/api-keys")
async def create_key(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    raw, khash, kprefix = make_api_key()
    k = APIKey(user_id=user.id, key_hash=khash, key_prefix=kprefix)
    db.add(k); db.commit()
    return {"key": raw, "prefix": kprefix}

@app.get("/auth/api-keys")
async def list_keys(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    keys = db.query(APIKey).filter(APIKey.user_id == user.id).all()
    return [{"id": k.id, "prefix": k.key_prefix, "active": k.active, "created_at": k.created_at.isoformat()} for k in keys]

@app.delete("/auth/api-keys/{key_id}")
async def delete_key(key_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    k = db.query(APIKey).filter(APIKey.id == key_id, APIKey.user_id == user.id).first()
    if not k:
        raise HTTPException(404, "Key not found")
    db.delete(k); db.commit()
    return {"msg": "deleted"}

@app.patch("/auth/api-keys/{key_id}/activate")
async def activate_key(key_id: int, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    k = db.query(APIKey).filter(APIKey.id == key_id, APIKey.user_id == user.id).first()
    if not k:
        raise HTTPException(404, "Key not found")
    k.active = not k.active
    db.commit()
    return {"active": k.active}

# Admin: Upstream Keys
@app.post("/admin/upstream-keys")
async def create_upstream_key(request: Request, db: Session = Depends(get_db), user: User = Depends(get_admin_user)):
    data = await request.json()
    k = UpstreamKey(name=data.get("name", ""), api_key=data.get("api_key", ""),
                    base_url=data.get("base_url", BASE_URL), models=data.get("models", ""),
                    auth_type=data.get("auth_type", "bearer"), active=data.get("active", True))
    db.add(k); db.commit()
    return {"id": k.id, "name": k.name}

@app.get("/admin/upstream-keys")
async def list_upstream_keys(db: Session = Depends(get_db), user: User = Depends(get_admin_user)):
    keys = db.query(UpstreamKey).order_by(UpstreamKey.id.desc()).all()
    return [{"id": k.id, "name": k.name, "api_key": k.api_key, "base_url": k.base_url,
             "models": k.models, "auth_type": getattr(k, "auth_type", "bearer") or "bearer", "active": k.active,
             "created_at": k.created_at.isoformat()} for k in keys]

@app.put("/admin/upstream-keys/{key_id}")
async def update_upstream_key(key_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(get_admin_user)):
    k = db.query(UpstreamKey).get(key_id)
    if not k:
        raise HTTPException(404, "Key not found")
    data = await request.json()
    if "name" in data: k.name = data["name"]
    if "api_key" in data and data["api_key"]: k.api_key = data["api_key"]
    if "base_url" in data: k.base_url = data["base_url"]
    if "models" in data: k.models = data["models"]
    if "auth_type" in data: k.auth_type = data["auth_type"]
    if "active" in data: k.active = data["active"]
    db.commit()
    return {"msg": "updated"}

@app.delete("/admin/upstream-keys/{key_id}")
async def delete_upstream_key(key_id: int, db: Session = Depends(get_db), user: User = Depends(get_admin_user)):
    k = db.query(UpstreamKey).get(key_id)
    if not k:
        raise HTTPException(404, "Key not found")
    db.delete(k); db.commit()
    return {"msg": "deleted"}

@app.post("/admin/upstream-keys/{key_id}/test")
async def test_upstream_key(key_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(get_admin_user)):
    try:
        data = await request.json()
    except:
        data = {}
    k = db.query(UpstreamKey).get(key_id)
    if not k:
        raise HTTPException(404, "Key not found")
    # Use provided model, or fallback to upstream's first bound model
    model_id = data.get("model", "")
    if not model_id and k.models:
        model_id = k.models.split(",")[0].strip()
    if not model_id:
        model_id = "hy3-preview" 
    prompt = data.get("prompt", "Hi")
    test_body = {"model": model_id, "messages": [{"role": "user", "content": prompt}], "max_tokens": 200}
    start = time.time()
    result, status = await proxy_request("/chat/completions", test_body, upstream_key=k.api_key, base_url=k.base_url, auth_type=getattr(k, "auth_type", "bearer") or "bearer")
    elapsed = round((time.time() - start) * 1000)
    if status != 200:
        return {"success": False, "error": result.get("error", {}).get("message", str(result)), "ms": elapsed}
    return {"success": True, "ms": elapsed, "response": result.get("choices", [{}])[0].get("message", {}).get("content", "")}

# Admin: Customer Keys
@app.post("/admin/customer-keys")
async def create_customer_key(request: Request, db: Session = Depends(get_db), user: User = Depends(get_admin_user)):
    try:
        body = await request.json()
    except:
        body = {}
    name = body.get("name", "") or request.query_params.get("name", "")
    expires_days = int(body.get("expires_days", 0) or request.query_params.get("expires_days", 0))
    raw, khash, kprefix = make_api_key()
    expires_at = None
    if expires_days > 0:
        expires_at = datetime.now() + timedelta(days=expires_days)
    k = CustomerKey(key_hash=khash, key_prefix=kprefix, name=name, expires_at=expires_at, key_raw_encrypted=encrypt_key(raw))
    db.add(k); db.commit()
    return {"key": raw, "prefix": kprefix, "id": k.id, "name": name, "expires_at": expires_at.isoformat() if expires_at else None}

@app.get("/admin/customer-keys")
async def list_customer_keys(db: Session = Depends(get_db), user: User = Depends(get_admin_user)):
    keys = db.query(CustomerKey).order_by(CustomerKey.id.desc()).all()
    return [{"id": k.id, "name": k.name, "prefix": k.key_prefix, "active": k.active,
             "expires_at": k.expires_at.isoformat() if k.expires_at else None,
             "created_at": k.created_at.isoformat()} for k in keys]

@app.get("/admin/customer-keys/{key_id}/reveal")
async def reveal_customer_key(key_id: int, db: Session = Depends(get_db), user: User = Depends(get_admin_user)):
    k = db.query(CustomerKey).get(key_id)
    if not k:
        raise HTTPException(404, "Key not found")
    if not k.key_raw_encrypted:
        raise HTTPException(404, "Key not stored")
    try:
        raw_key = decrypt_key(k.key_raw_encrypted)
    except Exception:
        raise HTTPException(500, "Decryption failed")
    return {"id": k.id, "name": k.name, "key": raw_key, "prefix": k.key_prefix}

@app.delete("/admin/customer-keys/{key_id}")
async def delete_customer_key(key_id: int, db: Session = Depends(get_db), user: User = Depends(get_admin_user)):
    k = db.query(CustomerKey).get(key_id)
    if not k:
        raise HTTPException(404, "Key not found")
    db.delete(k); db.commit()
    return {"msg": "deleted"}

@app.put("/admin/customer-keys/{key_id}")
async def update_customer_key(key_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(get_admin_user)):
    data = await request.json()
    k = db.query(CustomerKey).get(key_id)
    if not k:
        raise HTTPException(404, "Key not found")
    if "name" in data:
        k.name = data["name"]
    if "active" in data:
        k.active = data["active"]
    if "expires_days" in data:
        if data["expires_days"] > 0:
            k.expires_at = datetime.now() + timedelta(days=data["expires_days"])
        else:
            k.expires_at = None
    db.commit()
    return {"msg": "updated"}

@app.post("/admin/customer-keys/{key_id}/test")
async def test_customer_key(key_id: int, request: Request, db: Session = Depends(get_db), user: User = Depends(get_admin_user)):
    data = await request.json()
    model_id = data.get("model", "hy3-preview")
    model_name = data.get("model_name", model_id)
    k = db.query(CustomerKey).get(key_id)
    if not k:
        raise HTTPException(404, "Key not found")
    prompt = data.get("prompt", "Hi")
    test_body = {"model": model_id, "messages": [{"role": "user", "content": prompt}], "max_tokens": 200}
    start = time.time()
    try:
        upstream_key, base_url, auth_type = get_upstream_key_for_model(model_id, db)
        result, status = await proxy_request("/chat/completions", test_body, upstream_key=upstream_key, base_url=base_url, auth_type=auth_type)
        elapsed = round((time.time() - start) * 1000)
        if status != 200:
            error_msg = result.get("error", {}).get("message", str(result))
            return {"success": False, "model": model_id, "model_name": model_name, "error": error_msg, "ms": elapsed}
        usage = result.get("usage", {})
        input_t = usage.get("prompt_tokens", 0)
        output_t = usage.get("completion_tokens", 0)
        cost = input_t * 0.000002 + output_t * 0.000006
        resp_text = result.get("choices", [{}])[0].get("message", {}).get("content", "")
        db.add(UsageLog(customer_key_id=k.id, model=model_id, input_tokens=input_t, output_tokens=output_t, cost=cost, request_content=prompt[:500], response_content=resp_text[:500]))
        db.commit()
        return {"success": True, "model": model_id, "model_name": model_name, "ms": elapsed,
                "input_tokens": input_t, "output_tokens": output_t,
                "response": result.get("choices", [{}])[0].get("message", {}).get("content", "")[:100]}
    except Exception as e:
        return {"success": False, "model": model_id, "model_name": model_name, "error": str(e), "ms": round((time.time() - start) * 1000)}

# Chat Completions
@app.post("/v1/chat/completions")
@limiter.limit(f"{RATE_LIMIT_PMT}/minute")
async def chat_completions(request: Request, db: Session = Depends(get_db)):
    user, k = get_user_by_key(request, db)
    body = await request.json()
    model = body.get("model", "")
    is_stream = body.get("stream", False)
    upstream_key, base_url, auth_type = get_upstream_key_for_model(model, db)

    # Streaming mode
    if is_stream:
        url = base_url + "/chat/completions"
        if auth_type == "basic":
            hdrs = {"Authorization": f"Basic {upstream_key}", "Content-Type": "application/json"}
        else:
            hdrs = {"Authorization": f"Bearer {upstream_key}", "Content-Type": "application/json"}

        req_content = ""
        msgs = body.get("messages", [])
        if msgs:
            req_content = msgs[-1].get("content", "")[:2000]
        log_entry = UsageLog(customer_key_id=k.id if k else None, user_id=user.id if user else None,
                            model=model, input_tokens=0, output_tokens=0, cost=0,
                            request_content=req_content, response_content="")
        db.add(log_entry)
        db.commit()
        log_id = log_entry.id

        async def stream_generator():
            collected = []
            input_t = 0
            output_t = 0
            async with httpx.AsyncClient(timeout=120.0) as client:
                async with client.stream("POST", url, json=body, headers=hdrs) as resp:
                    async for chunk in resp.aiter_bytes():
                        yield chunk
                        try:
                            for line in chunk.decode("utf-8", errors="ignore").split("\n"):
                                if line.startswith("data: ") and line != "data: [DONE]":
                                    d = json.loads(line[6:])
                                    delta = d.get("choices", [{}])[0].get("delta", {})
                                    if "content" in delta and delta["content"]:
                                        collected.append(delta["content"])
                                    usage = d.get("usage", {})
                                    if usage.get("prompt_tokens"):
                                        input_t = usage["prompt_tokens"]
                                    if usage.get("completion_tokens"):
                                        output_t = usage["completion_tokens"]
                        except:
                            pass
            # Update log with collected response
            try:
                db2 = SessionLocal()
                log = db2.query(UsageLog).get(log_id)
                if log:
                    log.response_content = "".join(collected)[:2000]
                    log.input_tokens = input_t
                    log.output_tokens = output_t
                    log.cost = input_t * 0.000002 + output_t * 0.000006
                db2.commit()
                db2.close()
            except:
                pass

        return StreamingResponse(stream_generator(), media_type="text/event-stream")

    # Non-streaming mode
    result, status = await proxy_request("/chat/completions", body, upstream_key=upstream_key, base_url=base_url, auth_type=auth_type)
    if status != 200:
        raise HTTPException(status_code=status, detail=result)
    usage = result.get("usage", {})
    input_t = usage.get("prompt_tokens", 0)
    output_t = usage.get("completion_tokens", 0)
    cost = input_t * 0.000002 + output_t * 0.000006
    req_content = ""
    msgs = body.get("messages", [])
    if msgs:
        req_content = msgs[-1].get("content", "")[:500]
    resp_content = ""
    choices = result.get("choices", [])
    if choices:
        resp_content = choices[0].get("message", {}).get("content", "")[:500]
    if k:
        db.add(UsageLog(customer_key_id=k.id, model=model, input_tokens=input_t, output_tokens=output_t, cost=cost, request_content=req_content, response_content=resp_content))
    else:
        user.balance = max(0, user.balance - cost)
        db.add(UsageLog(user_id=user.id, model=model, input_tokens=input_t, output_tokens=output_t, cost=cost, request_content=req_content, response_content=resp_content))
    db.commit()
    return result

# Admin
@app.get("/admin/users")
async def admin_users(db: Session = Depends(get_db), user: User = Depends(get_admin_user)):
    users = db.query(User).order_by(User.id.desc()).all()
    return [{"id": u.id, "email": u.email, "balance": u.balance, "is_admin": u.is_admin, "created_at": u.created_at.isoformat()} for u in users]

@app.post("/admin/topup")
async def admin_topup(email: str, amount: float, db: Session = Depends(get_db), user: User = Depends(get_admin_user)):
    u = db.query(User).filter(User.email == email).first()
    if not u:
        raise HTTPException(404, "User not found")
    u.balance += amount
    db.commit()
    return {"balance": u.balance}

@app.delete("/admin/users/{uid}")
async def admin_delete_user(uid: int, db: Session = Depends(get_db), user: User = Depends(get_admin_user)):
    u = db.query(User).get(uid)
    if not u:
        raise HTTPException(404, "User not found")
    db.delete(u); db.commit()
    return {"msg": "deleted"}

@app.get("/admin/usage")
async def admin_usage(limit: int = 100, key_name: str = None, start_date: str = None, end_date: str = None, model: str = None, db: Session = Depends(get_db), user: User = Depends(get_admin_user)):
    query = db.query(UsageLog).order_by(UsageLog.id.desc())
    if key_name:
        # Filter by customer name
        matching_keys = db.query(CustomerKey.id).filter(CustomerKey.name.ilike(f"%{key_name}%")).all()
        matching_ids = [mk[0] for mk in matching_keys]
        if matching_ids:
            query = query.filter(UsageLog.customer_key_id.in_(matching_ids))
        else:
            return []
    if start_date:
        start_dt = datetime.fromisoformat(start_date)
        query = query.filter(UsageLog.created_at >= start_dt)
    if end_date:
        end_dt = datetime.fromisoformat(end_date + "T23:59:59")
        query = query.filter(UsageLog.created_at <= end_dt)
    if model:
        query = query.filter(UsageLog.model == model)
    logs = query.limit(limit).all()
    result = []
    for log in logs:
        key_name = None
        key_prefix = None
        if log.customer_key_id:
            ck = db.query(CustomerKey).get(log.customer_key_id)
            if ck:
                key_name = ck.name
                key_prefix = ck.key_prefix
        elif log.user_id:
            u = db.query(User).get(log.user_id)
            if u:
                key_name = u.email
        result.append({"id": log.id, "key_id": log.customer_key_id or log.user_id, "key_name": key_name, "key_prefix": key_prefix,
                       "model": log.model, "input_tokens": log.input_tokens, "output_tokens": log.output_tokens,
                       "cost": log.cost, "request_content": getattr(log, "request_content", None) or "",
                       "response_content": getattr(log, "response_content", None) or "",
                       "created_at": log.created_at.isoformat()})
    return result

@app.get("/admin/stats")
async def admin_stats(db: Session = Depends(get_db), user: User = Depends(get_admin_user)):
    total_users = db.query(func.count(User.id)).scalar()
    total_logs = db.query(func.count(UsageLog.id)).scalar()
    total_cost = db.query(func.sum(UsageLog.cost)).scalar() or 0
    active_customer_keys = db.query(func.count(CustomerKey.id)).filter(CustomerKey.active == True).scalar()
    active_upstream_keys = db.query(func.count(UpstreamKey.id)).filter(UpstreamKey.active == True).scalar()
    return {"total_users": total_users, "total_logs": total_logs, "total_cost": round(total_cost, 6),
            "active_customer_keys": active_customer_keys, "active_upstream_keys": active_upstream_keys}

@app.post("/admin/test-model")
async def test_model(request: Request, db: Session = Depends(get_db), user: User = Depends(get_admin_user)):
    data = await request.json()
    model_id = data.get("model", "hy3-preview")
    upstream_key, base_url = get_upstream_key_for_model(model_id, db)
    test_body = {"model": model_id, "messages": [{"role": "user", "content": "Hi"}], "max_tokens": 10}
    start = time.time()
    result, status = await proxy_request("/chat/completions", test_body, upstream_key=upstream_key, base_url=base_url)
    elapsed = round((time.time() - start) * 1000)
    if status != 200:
        return {"success": False, "error": result.get("error", {}).get("message", str(result)), "ms": elapsed}
    return {"success": True, "ms": elapsed, "response": result.get("choices", [{}])[0].get("message", {}).get("content", "")[:100]}

@app.middleware("http")
async def no_cache(request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-cache"
    return response

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
