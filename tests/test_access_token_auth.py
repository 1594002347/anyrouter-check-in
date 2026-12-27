import json

import checkin
from checkin import check_in_account, login_with_password, logout_after_password_login
from utils.config import AccountConfig, AppConfig, ProviderConfig, load_accounts_config


def test_load_accounts_config_accepts_token_only(monkeypatch):
	monkeypatch.setenv('ANYROUTER_ACCOUNTS', json.dumps([{'name': 'token-account', 'token': 'test-token'}]))

	accounts = load_accounts_config()

	assert accounts is not None
	assert accounts[0].username == ''
	assert accounts[0].password == ''
	assert accounts[0].has_access_token()


def test_login_uses_bearer_token_without_password_request():
	class FakeClient:
		def post(self, *args, **kwargs):
			raise AssertionError('Access-token authentication must not call password login')

	account = AccountConfig(token='test-token')

	headers = login_with_password(
		FakeClient(), 'token-account', ProviderConfig(name='test', domain='https://example.com'), account
	)

	assert headers is not None
	assert headers['Authorization'].startswith('Bearer ')
	assert headers['Authorization'].endswith('test-token')


def test_logout_after_password_login_revokes_session():
	calls = []

	class FakeResponse:
		status_code = 200

		def json(self):
			return {'success': True}

	class FakeClient:
		def post(self, url, headers=None, timeout=None):
			calls.append((url, headers))
			return FakeResponse()

	headers = {'Authorization': 'Bearer jwt-token', 'Origin': 'https://example.com'}
	result = logout_after_password_login(
		FakeClient(), 'pwd-account', ProviderConfig(name='test', domain='https://example.com'), headers
	)

	assert result is True
	assert calls == [('https://example.com/api/user/auth/logout', headers)]


def test_logout_failure_retries_and_returns_false():
	calls = []

	class FakeClient:
		def post(self, *args, **kwargs):
			calls.append((args, kwargs))
			raise RuntimeError('network down')

	result = logout_after_password_login(
		FakeClient(),
		'pwd-account',
		ProviderConfig(name='test', domain='https://example.com'),
		{'Authorization': 'Bearer jwt-token'},
		retry_delay=0,
	)

	assert result is False
	assert len(calls) == 2


def test_logout_http_200_success_false_is_failure():
	calls = []

	class FakeResponse:
		status_code = 200

		def json(self):
			return {'success': False, 'message': 'session not revoked'}

	class FakeClient:
		def post(self, *args, **kwargs):
			calls.append((args, kwargs))
			return FakeResponse()

	result = logout_after_password_login(
		FakeClient(),
		'pwd-account',
		ProviderConfig(name='test', domain='https://example.com'),
		{'Authorization': 'Bearer jwt-token'},
		retry_delay=0,
	)

	assert result is False
	assert len(calls) == 2


def test_logout_retry_can_recover():
	calls = []

	class FakeResponse:
		def __init__(self, status_code, payload):
			self.status_code = status_code
			self.payload = payload

		def json(self):
			return self.payload

	class FakeClient:
		def post(self, *args, **kwargs):
			calls.append((args, kwargs))
			if len(calls) == 1:
				return FakeResponse(500, {'success': False})
			return FakeResponse(200, {'success': True})

	result = logout_after_password_login(
		FakeClient(),
		'pwd-account',
		ProviderConfig(name='test', domain='https://example.com'),
		{'Authorization': 'Bearer jwt-token'},
		retry_delay=0,
	)

	assert result is True
	assert len(calls) == 2


async def test_check_in_account_reports_logout_failure(monkeypatch):
	calls = []

	class FakeResponse:
		def __init__(self, status_code, payload):
			self.status_code = status_code
			self.payload = payload
			self.text = json.dumps(payload)

		def json(self):
			return self.payload

	class FakeCookies(dict):
		def update(self, other):
			super().update(other or {})

	class FakeClient:
		def __init__(self, *args, **kwargs):
			self.cookies = FakeCookies()

		def post(self, url, headers=None, json=None, params=None, timeout=None):
			calls.append(url)
			if url.endswith('/api/user/login'):
				return FakeResponse(200, {'success': True, 'data': {'access_token': 'jwt-token'}})
			if url.endswith('/api/user/checkin'):
				return FakeResponse(200, {'success': True})
			if url.endswith('/api/user/auth/logout'):
				return FakeResponse(500, {'success': False, 'message': 'logout unavailable'})
			raise AssertionError(url)

		def get(self, url, headers=None, timeout=None):
			calls.append(url)
			return FakeResponse(200, {'success': True, 'data': {'quota': 500000, 'used_quota': 0}})

		def close(self):
			calls.append('close')

	monkeypatch.setattr(checkin.httpx, 'Client', FakeClient)
	# 避免测试等待重试间隔
	monkeypatch.setattr(checkin.time, 'sleep', lambda _seconds: None)

	provider = ProviderConfig(name='test', domain='https://example.com', sign_in_path='/api/user/checkin')
	account = AccountConfig(username='dummy-user', password='dummy-password', provider='test', name='dummy')

	success, _before, _after, logout_success = await check_in_account(
		account, 0, AppConfig(providers={'test': provider})
	)

	assert success is True
	assert logout_success is False
	assert calls.count('https://example.com/api/user/auth/logout') == 2
