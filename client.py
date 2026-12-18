import json
from uuid import uuid4

import httpx
from cryptography.exceptions import InvalidTag
from shared.crypto import AesService, RsaService


def exchange(api, text):
    response = api.get('/api/crypto-keys/random').raise_for_status()
    rsa_id = response.headers['x-rsa-id']
    secret = AesService.generate()
    sid = str(uuid4())
    payload = json.dumps({'sid': sid, 'key': secret.key, 'iv': secret.iv})
    wrapped = RsaService.encrypt(response.json(), payload)
    ack = api.post('/api/sessions', headers={'x-rsa-id': rsa_id},
                   json={'data': wrapped}).raise_for_status()
    if ack.json()['session'] != sid:
        raise ValueError('Session mismatch')
    data = AesService.encrypt(secret, text, 'request:' + sid)
    result = api.post('/api/messages', headers={'x-session-id': sid},
                      json={'data': data}).raise_for_status()
    reply = AesService.decrypt(secret, result.json()['data'], 'response:' + sid)
    return rsa_id, sid, reply


if __name__ == '__main__':
    with httpx.Client(base_url='http://127.0.0.1:8000', timeout=15, trust_env=False) as api:
        while True:
            text = input('Повідомлення (Enter для виходу): ')
            if not text:
                break
            try:
                number, sid, reply = exchange(api, text)
                print(f'RSA ID: {number}\nСесія: {sid}\nВідповідь: {reply}')
            except (httpx.HTTPError, ValueError, InvalidTag) as exc:
                print('Помилка обміну. Перевір сервер і довжину повідомлення.', exc)
