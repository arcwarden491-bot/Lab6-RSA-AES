import json
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from uuid import UUID

from cryptography.exceptions import InvalidTag
from fastapi import FastAPI, Header, HTTPException, Response
from pydantic import BaseModel, Field

from shared.crypto import AesKey, AesService, RsaService


@asynccontextmanager
async def lifespan(app):
    app.state.keys = {i: RsaService.generate() for i in range(1, 11)}
    app.state.sessions = {}
    yield
    app.state.sessions.clear()
    app.state.keys.clear()


app = FastAPI(title='Lab 6 · RSA & AES', lifespan=lifespan)


class Packet(BaseModel):
    data: str = Field(min_length=1, max_length=100000)


@app.post('/api/crypto-keys/generate/rsa-keys', responses={400: {'description': 'Generation failed'}})
async def generate() -> int:
    try:
        pair = RsaService.generate()
    except Exception as error:
        raise HTTPException(400, 'RSA key generation failed') from error
    number = len(app.state.keys) + 1
    app.state.keys[number] = pair
    return number


def lookup(number):
    if number not in app.state.keys:
        raise HTTPException(404, 'Unknown RSA key')
    return app.state.keys[number]


@app.get('/api/crypto-keys/rsa-public-key/{id}', responses={404: {'description': 'Unknown key'}})
async def public_key(id: int) -> str:
    return lookup(id).public


@app.get('/api/crypto-keys/random')
async def random_key(response: Response) -> str:
    number = secrets.choice(list(app.state.keys))
    response.headers['x-rsa-id'] = str(number)
    return lookup(number).public


@app.post('/api/sessions')
async def open_session(packet: Packet, x_rsa_id: int = Header()):
    private = lookup(x_rsa_id).private
    try:
        obj = json.loads(RsaService.decrypt(private, packet.data))
        sid = str(UUID(str(obj['sid'])))
        secret = AesKey(obj['key'], obj['iv'])
    except (ValueError, TypeError, KeyError):
        raise HTTPException(400, 'Invalid session packet')
    if sid in app.state.sessions:
        raise HTTPException(409, 'Session already exists')
    app.state.sessions[sid] = secret
    return {'session': sid}


@app.post('/api/messages')
async def message(packet: Packet, x_session_id: UUID = Header()) -> Packet:
    sid = str(x_session_id)
    secret = app.state.sessions.get(sid)
    if secret is None:
        raise HTTPException(404, 'Unknown session')
    try:
        text = AesService.decrypt(secret, packet.data, 'request:' + sid)
    except (ValueError, InvalidTag):
        raise HTTPException(400, 'Invalid message')
    stamp = datetime.now(timezone.utc).isoformat(timespec='seconds')
    reply = f'{text} | Отримано: {stamp}'
    return Packet(data=AesService.encrypt(secret, reply, 'response:' + sid))
