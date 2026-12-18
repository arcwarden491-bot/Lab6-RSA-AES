import unittest
from unittest.mock import patch
from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient
from shared.crypto import RsaService, AesService
from server import app
from client import exchange


class CryptoTests(unittest.TestCase):
    def test_rsa(self):
        pair = RsaService.generate()
        data = RsaService.encrypt(pair.public, 'Ключ')
        self.assertEqual(RsaService.decrypt(pair.private, data), 'Ключ')

    def test_aes(self):
        secret = AesService.generate()
        for text in ['', 'Привіт!', 'x' * 5000]:
            data = AesService.encrypt(secret, text)
            self.assertEqual(AesService.decrypt(secret, data), text)
            self.assertNotEqual(data, AesService.encrypt(secret, text))

    def test_aes_context(self):
        secret = AesService.generate()
        data = AesService.encrypt(secret, 'Олег', 'request')
        with self.assertRaises(InvalidTag):
            AesService.decrypt(secret, data, 'response')


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = TestClient(app).__enter__()
        cls.addClassCleanup(cls.api.__exit__, None, None, None)

    def test_keys(self):
        path = '/api/crypto-keys/rsa-public-key/'
        for i in range(1, 11):
            self.assertEqual(self.api.get(path + str(i)).status_code, 200)
        number = self.api.post('/api/crypto-keys/generate/rsa-keys').json()
        self.assertEqual(number, 11)
        self.assertTrue(self.api.get(path + str(number)).json())
        self.assertEqual(self.api.get(path + '999').status_code, 404)

    def test_generation_error(self):
        with patch.object(RsaService, 'generate', side_effect=RuntimeError):
            self.assertEqual(self.api.post('/api/crypto-keys/generate/rsa-keys').status_code, 400)

    def test_exchange(self):
        a = exchange(self.api, 'Олег, КС-43')
        b = exchange(self.api, 'Ще одне повідомлення')
        self.assertNotEqual(a[1], b[1])
        self.assertIn('Олег, КС-43 | Отримано:', a[2])
        self.assertIn('Ще одне повідомлення', b[2])
