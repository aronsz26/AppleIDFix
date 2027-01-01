#!/usr/bin/env python3
# Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
# Source available, see LICENSE: read only, no copying or changing without permission.
# fake gsa.apple.com + anisette server for local tests. never talks to apple.
# usage: mock_gsa.py PORT [--mode none|device|sms] [--proto s2k|s2k_fo] [--bad-m2]
import argparse, base64, json, os, plistlib, secrets, sys, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(__file__))
import srp_ref as R
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

USER = 'test@example.com'
PASSWORD = 'correct horse'
CODE = '123456'
ITERS = 1000
ADSID = '000123-45-mock'
IDMS = 'mock-idms-token'
PET = 'mock-pet-token'

ap = argparse.ArgumentParser()
ap.add_argument('port', type=int)
ap.add_argument('--mode', default='device')
ap.add_argument('--proto', default='s2k')
ap.add_argument('--bad-m2', action='store_true')
ap.add_argument('--html-auth', action='store_true')  # /auth as web page + cookie, like apple
ap.add_argument('--busy', type=int, default=0)  # answer the first n login posts with 503
args = ap.parse_args()

SALT = secrets.token_bytes(16)
state = {'validated': args.mode == 'none', 'pending': {}, 'sk': secrets.token_bytes(32), 'log': []}


def log(*a):
    print('[mock]', *a, flush=True)


def need_anisette(cpd, where):
    for k in ('X-Apple-I-MD', 'X-Apple-I-MD-M', 'X-Mme-Device-Id', 'X-Apple-I-Client-Time'):
        if k not in cpd:
            raise ValueError('%s: missing %s' % (where, k))


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, body=b'', ctype='text/x-xml-plist'):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def plist(self, d):
        self.reply(200, plistlib.dumps(d))

    def status(self, ec=0, em='', **extra):
        st = {'ec': ec, 'em': em}
        st.update(extra)
        return st

    def body(self):
        n = int(self.headers.get('Content-Length') or 0)
        return self.rfile.read(n)

    def check_identity(self):
        tok = self.headers.get('X-Apple-Identity-Token', '')
        want = base64.b64encode(('%s:%s' % (ADSID, IDMS)).encode()).decode()
        if tok != want:
            raise ValueError('bad identity token')
        for k in ('X-Apple-I-MD', 'X-Apple-I-MD-M', 'X-Apple-App-Info'):
            if not self.headers.get(k):
                raise ValueError('2fa: missing header ' + k)

    def do_GET(self):
        try:
            if self.path == '/anisette':
                return self.reply(200, json.dumps({
                    'X-Apple-I-MD': base64.b64encode(secrets.token_bytes(16)).decode(),
                    'X-Apple-I-MD-M': base64.b64encode(b'mock-machine').decode(),
                    'X-Apple-I-MD-LU': base64.b64encode(b'mock-lu').decode(),
                    'X-Apple-I-MD-RINFO': '17106176',
                    'X-Apple-I-SRL-NO': '0',
                    'X-Apple-I-Client-Time': '2026-12-08T03:00:00Z',
                    'X-Apple-I-TimeZone': 'UTC',
                    'X-Apple-Locale': 'en_US',
                    'X-MMe-Client-Info': '<MacBookPro13,2> <macOS;13.1;22C65> <com.apple.AuthKit/1 (com.apple.akd/1.0)>',
                    'X-Mme-Device-Id': str(uuid.UUID(int=1)).upper(),
                }).encode(), 'application/json')
            if self.path == '/auth/verify/trusteddevice':
                self.check_identity()
                log('push sent to trusted devices')
                return self.reply(200, b'<html>ok</html>', 'text/html')
            if self.path == '/grandslam/GsService2/validate':
                self.check_identity()
                if self.headers.get('security-code') == CODE:
                    state['validated'] = True
                    log('2fa code ok')
                    return self.plist({'ec': 0, 'em': ''})
                log('2fa code wrong')
                return self.plist({'ec': -21669, 'em': 'Incorrect verification code.'})
            if self.path == '/auth' and args.html_auth:
                self.check_identity()
                page = ('<html><script type="application/json" class="boot_args">'
                        '{"direct":{"phoneNumberVerification":{"trustedPhoneNumber":{"id":3,"nonFTEU":true}}}}</script></html>').encode()
                self.send_response(200)
                self.send_header('Content-Type', 'text/html')
                self.send_header('Set-Cookie', 'dslang=US-EN; Path=/')
                self.send_header('Set-Cookie', 'aa=MOCKCOOKIE; Path=/; Secure')
                self.send_header('Content-Length', str(len(page)))
                self.end_headers()
                return self.wfile.write(page)
            if self.path == '/auth':
                self.check_identity()
                return self.reply(200, json.dumps({'trustedPhoneNumbers': [
                    {'id': 1, 'numberWithDialCode': '+43 ••• •• 12', 'pushMode': 'sms'}]}).encode(), 'application/json')
            self.reply(404)
        except ValueError as e:
            log('reject:', e)
            self.reply(400, str(e).encode(), 'text/plain')

    def do_PUT(self):
        try:
            if self.path == '/auth/verify/phone/':
                self.check_identity()
                b = json.loads(self.body())
                assert b['mode'] == 'sms' and b['phoneNumber']['id'] == 1
                log('sms sent')
                return self.reply(200, b'{}', 'application/json')
            self.reply(404)
        except (ValueError, KeyError, AssertionError) as e:
            log('reject:', e)
            self.reply(400)

    def do_POST(self):
        try:
            if self.path == '/auth/verify/phone/put?referrer=/auth' and args.html_auth:
                self.check_identity()
                b = json.loads(self.body())
                assert b['mode'] == 'sms' and b['phoneNumber']['id'] == 3
                assert self.headers.get('Cookie') == 'aa=MOCKCOOKIE'
                log('sms sent (web)')
                return self.reply(200, b'{}', 'application/json')
            if self.path.split('?')[0] == '/auth/verify/phone/securitycode':
                self.check_identity()
                b = json.loads(self.body())
                assert b['phoneNumber']['id'] == (3 if args.html_auth else 1)
                if b['securityCode']['code'] == CODE:
                    state['validated'] = True
                    log('sms code ok')
                    return self.reply(200, b'{}', 'application/json')
                return self.reply(400, b'{}', 'application/json')
            if self.path == '/setup/iosbuddy/loginDelegates':
                return self.login_delegates()
            if self.path != '/grandslam/GsService2':
                return self.reply(404)
            if self.headers.get('Content-Type') != 'text/x-xml-plist':
                raise ValueError('content type')
            raw = self.body()
            if args.busy > 0:
                args.busy -= 1
                log('busy')
                return self.reply(503, b'<html>busy</html>', 'text/html')
            req = plistlib.loads(raw)
            assert req['Header']['Version'] == '1.0.1'
            r = req['Request']
            need_anisette(r['cpd'], r['o'])
            # like apple since end of 2026
            if not (self.headers.get('X-Apple-Client-App-Name') and self.headers.get('X-Apple-I-Client-Bundle-Id') and r['cpd'].get('capp')
                    and r['cpd'].get('X-Apple-I-SRL-NO', 'x').strip('0')):
                log('no app name or serial number 0')
                return self.plist({'Response': {'Status': self.status(-20970, 'Your account information was entered incorrectly.')}})
            if r['o'] == 'init':
                return self.init(r)
            if r['o'] == 'complete':
                return self.complete(r)
            if r['o'] == 'apptokens':
                return self.apptokens(r)
            raise ValueError('unknown o')
        except (ValueError, KeyError, AssertionError) as e:
            log('reject:', e)
            self.reply(400, str(e).encode(), 'text/plain')

    def init(self, r):
        assert r['ps'] == ['s2k', 's2k_fo']
        if r['u'] != USER:
            return self.plist({'Response': {'Status': self.status(-20101, 'Your Apple ID or password was incorrect.')}})
        pk = R.password_key(PASSWORD, args.proto, SALT, ITERS)
        v = R.verifier(SALT, pk)
        b = R.bi(secrets.token_bytes(32))
        B = R.server_B(v, b)
        c = 'c-' + secrets.token_hex(8)
        state['pending'][c] = (R.bi(r['A2k']), B, b, v)
        log('init ok for', r['u'])
        self.plist({'Response': {'Status': self.status(), 's': SALT, 'B': R.ib(B), 'i': ITERS, 'sp': args.proto, 'c': c}})

    def complete(self, r):
        A, B, b, v = state['pending'].pop(r['c'])
        S = R.server_S(A, v, b)
        K = R.H(R.ib(S))
        if r['M1'] != R.m1(r['u'], SALT, A, B, K):
            log('M1 wrong -> bad password')
            return self.plist({'Response': {'Status': self.status(-22406, 'Your Apple ID or password was incorrect.')}})
        M2 = R.m2(A, r['M1'], K)
        if args.bad_m2:
            M2 = bytes(32)
        spd = {'adsid': ADSID, 'GsIdmsToken': IDMS, 'DsPrsId': 12345678901, 'sk': state['sk'], 'c': b'cookie-c',
               'acname': USER, 'fn': 'Test', 'ln': 'User'}
        st = self.status()
        if state['validated']:
            spd['t'] = {'com.apple.gs.idms.pet': {'token': PET, 'duration': 300, 'expiry': 0}}
        else:
            st['au'] = 'trustedDeviceSecondaryAuth' if args.mode == 'device' else 'secondaryAuth'
        key, iv = R.spd_key_iv(K)
        raw = plistlib.dumps(spd)
        raw = raw[raw.index(b'<plist'):]  # apple sends it without the prolog
        p = padding.PKCS7(128).padder()
        e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        ct = e.update(p.update(raw) + p.finalize()) + e.finalize()
        log('complete ok, au =', st.get('au'))
        self.plist({'Response': {'Status': st, 'M2': M2, 'spd': ct, 'np': b'x'}})

    def login_delegates(self):
        want = 'Basic ' + base64.b64encode(('%s:%s' % (USER, PET)).encode()).decode()
        if self.headers.get('Authorization') != want:
            log('loginDelegates: bad auth')
            return self.reply(401)
        for k in ('X-Apple-I-MD', 'X-Apple-I-MD-M', 'X-MMe-Client-Info'):
            if not self.headers.get(k):
                raise ValueError('loginDelegates: missing ' + k)
        b = plistlib.loads(self.body())
        assert b['apple-id'] == USER and b['password'] == PET and b['client-id']
        out = {name: {'status': 0, 'service-data': {'mock': True}} for name in b['delegates']}
        log('loginDelegates ok for', sorted(b['delegates']))
        self.plist({'status': 0, 'dsid': '12345678901', 'delegates': out})

    def apptokens(self, r):
        app = r['app'][0]
        if r['checksum'] != R.checksum(state['sk'], ADSID, app) or r['t'] != IDMS or r['u'] != ADSID:
            return self.plist({'Response': {'Status': self.status(-22410, 'bad checksum')}})
        tok = plistlib.dumps({'t': {app: {'token': 'app-token-for-' + app, 'duration': 3600}}})
        iv = secrets.token_bytes(16)
        et = b'XYZ' + iv + AESGCM(state['sk']).encrypt(iv, tok, b'XYZ')
        log('apptoken for', app)
        self.plist({'Response': {'Status': self.status(), 'et': et}})


log('listening on 127.0.0.1:%d mode=%s proto=%s' % (args.port, args.mode, args.proto))
ThreadingHTTPServer(('127.0.0.1', args.port), H).serve_forever()
