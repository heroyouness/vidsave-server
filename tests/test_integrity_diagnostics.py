import base64
import copy
import logging
import time
import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient
import public_api as api

@pytest.fixture(autouse=True)
def configured(monkeypatch):
    monkeypatch.setenv('GOOGLE_APPLICATION_CREDENTIALS','/private/hidden-credentials.json')
    monkeypatch.setenv('PLAY_ALLOWED_CERT_SHA256','ab'*32)
    monkeypatch.setenv('PLAY_MIN_VERSION_CODE','18')
    api._counts.clear();api._pending.clear();api._attempts.clear()
    api._last_event=None;api._last_rejection=None

NONCE=base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip('=')

def verdict(nonce=NONCE):
    return {'requestDetails':{'requestPackageName':api.PACKAGE,'nonce':nonce,'timestampMillis':str(int(time.time()*1000))},
        'appIntegrity':{'appRecognitionVerdict':'PLAY_RECOGNIZED','packageName':api.PACKAGE,'versionCode':'18','certificateSha256Digest':[base64.urlsafe_b64encode(bytes.fromhex('ab'*32)).decode().rstrip('=')]},
        'accountDetails':{'appLicensingVerdict':'LICENSED'},
        'deviceIntegrity':{'deviceRecognitionVerdict':['MEETS_DEVICE_INTEGRITY']}}

@pytest.mark.parametrize('section,key,value,expected',[
 ('requestDetails','requestPackageName','bad','request_package_mismatch'),
 ('requestDetails','nonce','bad','nonce_mismatch'),
 ('requestDetails','timestampMillis','0','token_timestamp_invalid'),
 ('appIntegrity','appRecognitionVerdict','UNRECOGNIZED_VERSION','app_unrecognized'),
 ('appIntegrity','packageName','bad','app_package_mismatch'),
 ('appIntegrity','certificateSha256Digest',[],'certificate_not_allowed'),
 ('appIntegrity','versionCode','17','app_version_too_old'),
 ('accountDetails','appLicensingVerdict','UNLICENSED','app_unlicensed'),
 ('deviceIntegrity','deviceRecognitionVerdict',[],'device_integrity_failed'),
])
def test_security_checks_reject_and_identify_reason(section,key,value,expected):
    p=verdict();p[section][key]=value
    with pytest.raises(HTTPException) as error:api.verify(p,NONCE)
    assert error.value.status_code==403
    assert error.value.detail['code']==expected
    assert api.diagnostics()['last_rejection']['code']==expected

@pytest.mark.parametrize('payload',[{},None,{'requestDetails':{}},{'requestDetails':None}])
def test_malformed_verdict_stays_closed(payload):
    with pytest.raises(HTTPException) as error:api.verify(payload,NONCE)
    assert error.value.status_code==403

def test_genuine_verdict_accepted():
    api.verify(verdict(),NONCE)
    assert api.diagnostics()['last_event']['code']=='integrity_verified'
    assert api.diagnostics()['last_rejection'] is None

def test_unrecognized_verdict_with_missing_app_fields_is_identified():
    p=verdict();p['appIntegrity']={'appRecognitionVerdict':'UNRECOGNIZED_VERSION'}
    with pytest.raises(HTTPException) as error:api.verify(p,NONCE)
    assert error.value.detail['code']=='app_unrecognized'

def client():
    app=FastAPI()
    api.register(app,lambda url:('test',url),lambda url,rights:{'download_path':'opaque','rights':rights})
    return TestClient(app)

def test_challenge_stages_single_use_and_no_sensitive_diagnostics(monkeypatch,caplog):
    c=client()
    with caplog.at_level(logging.INFO,logger='uvicorn.error'):
        response=c.post('/v2/challenge',json={'url':'https://example.org/private-title','rights_confirmed':True})
        assert response.status_code==200
        data=response.json()
        assert api.diagnostics()['last_event']['code']=='challenge_issued'
        monkeypatch.setattr(api,'decode',lambda token:verdict(data['nonce']))
        body={'challenge_id':data['challenge_id'],'integrity_token':'do-not-log-this-token'}
        assert c.post('/v2/resolve',json=body).status_code==200
        assert api.diagnostics()['counts']['proof_received']==1
        assert c.post('/v2/resolve',json=body).status_code==403
        assert api.diagnostics()['last_rejection']['code']=='challenge_expired_or_unknown'
        visible=str(api.diagnostics())+caplog.text
        for secret in [data['nonce'],data['challenge_id'],'do-not-log-this-token','private-title','hidden-credentials.json']:
            assert secret not in visible

def test_missing_configuration_is_not_bypassed(monkeypatch):
    monkeypatch.delenv('PLAY_ALLOWED_CERT_SHA256')
    r=client().post('/v2/challenge',json={'url':'https://example.org','rights_confirmed':True})
    assert r.status_code==503
    assert r.json()['detail']['code']=='server_not_configured'

def test_expired_challenge_still_rejected_without_google_call(monkeypatch):
    c=client();data=c.post('/v2/challenge',json={'url':'https://example.org','rights_confirmed':True}).json()
    nonce,url,_=api._pending[data['challenge_id']];api._pending[data['challenge_id']]=(nonce,url,0)
    monkeypatch.setattr(api,'decode',lambda token:pytest.fail('must not decode expired challenge'))
    assert c.post('/v2/resolve',json={'challenge_id':data['challenge_id'],'integrity_token':'token'}).status_code==403

def test_challenge_rate_limit_has_no_lock_deadlock():
    c=client()
    for _ in range(30):assert c.post('/v2/challenge',json={'url':'https://example.org','rights_confirmed':True}).status_code==200
    r=c.post('/v2/challenge',json={'url':'https://example.org','rights_confirmed':True})
    assert r.status_code==429
    assert api.diagnostics()['last_rejection']['code']=='challenge_rate_limit'

def test_health_has_only_safe_diagnostics():
    import app
    result=TestClient(app.app).get('/healthz')
    assert result.status_code==200
    assert result.json()['version']=='1.2.2'
    assert 'verification_diagnostics' in result.json()
    assert 'hidden-credentials.json' not in result.text

@pytest.mark.parametrize('raw',[bytes(range(32)), b'\xff'*32])
def test_base64_alphabet_and_padding_are_representation_only(raw):
    original=base64.urlsafe_b64encode(raw).decode().rstrip('=')
    for variant in [base64.urlsafe_b64encode(raw).decode(),base64.b64encode(raw).decode(),base64.b64encode(raw).decode().rstrip('=')]:
        assert api.matching_nonce(variant,original)

@pytest.mark.parametrize('invalid',[None,123,'', 'bad', 'A'*42,'A'*44,'A'*43+'==', 'A'*43+'\n', ' A'*22,'A'*42+'B'])
def test_invalid_or_noncanonical_nonces_are_rejected(invalid):
    assert not api.matching_nonce(invalid,NONCE)
    p=verdict();p['requestDetails']['nonce']=invalid
    with pytest.raises(HTTPException) as error:api.verify(p,NONCE)
    assert error.value.status_code==403

def test_different_32_byte_nonce_is_still_rejected():
    other=base64.urlsafe_b64encode(b'\xff'*32).decode()
    with pytest.raises(HTTPException) as error:api.verify(verdict(other),NONCE)
    assert error.value.detail['code']=='nonce_mismatch'

def test_padding_normalization_keeps_all_other_security_checks():
    api.verify(verdict(NONCE+'='),NONCE)
    assert api.diagnostics()['counts']['nonce_encoding_normalized']==1
    p=verdict(NONCE+'=');p['appIntegrity']['certificateSha256Digest']=[]
    with pytest.raises(HTTPException) as error:api.verify(p,NONCE)
    assert error.value.detail['code']=='certificate_not_allowed'
