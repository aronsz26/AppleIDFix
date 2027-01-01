#!/usr/bin/env python3
# Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.
# Source available, see LICENSE: read only, no copying or changing without permission.
# runs login-test against mock_gsa.py in every mode. usage: run_mock.py path/to/login-test
import os, socket, subprocess, sys, time

LT = sys.argv[1]
HERE = os.path.dirname(os.path.abspath(__file__))
fails = 0


def free_port():
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    p = s.getsockname()[1]
    s.close()
    return p


def run(name, mock_args, lt_args, want_rc, want_text):
    global fails
    port = free_port()
    m = subprocess.Popen([sys.executable, os.path.join(HERE, 'mock_gsa.py'), str(port)] + mock_args,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    for _ in range(50):
        try:
            socket.create_connection(('127.0.0.1', port), 0.1).close()
            break
        except OSError:
            time.sleep(0.1)
    url = 'http://127.0.0.1:%d' % port
    args = [a.replace('MOCK', url) for a in lt_args]
    p = subprocess.run([LT] + args, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    m.terminate()
    mlog = m.communicate()[0]
    ok = p.returncode == want_rc and all(t in p.stdout for t in want_text)
    print('%s %s' % ('ok  ' if ok else 'FAIL', name))
    if not ok:
        fails += 1
        print(p.stdout[-3000:], p.stderr[-1000:], mlog[-2000:])


run('no 2fa + delegates', ['--mode', 'none'], ['--mock', 'MOCK', '--yes', '--delegates'], 0,
    ['PET: da', 'delegate com.apple.mobileme: status 0', 'App-Token holen', 'Token da'])
run('trusted device 2fa', ['--mode', 'device'], ['--mock', 'MOCK', '--yes'], 0,
    ['needs code from trusted device', 'Push angefordert: ok', 'Code geprüft: ok', 'PET: da'])
run('sms 2fa', ['--mode', 'sms'], ['--mock', 'MOCK', '--yes'], 0,
    ['needs sms code', 'SMS angefordert an Nummer 1: ok', 'Code geprüft: ok', 'PET: da'])
run('sms 2fa, /auth as web page', ['--mode', 'sms', '--html-auth'], ['--mock', 'MOCK', '--yes'], 0,
    ['SMS angefordert an Nummer 3: ok', 'Code geprüft: ok', 'PET: da'])
run('wrong sms code', ['--mode', 'sms', '--html-auth'], ['--mock', 'MOCK', '--yes', '--code', '000000'], 1, ['Code geprüft: http error'])
run('busy twice, then ok', ['--mode', 'none', '--busy', '2'], ['--mock', 'MOCK', '--yes'], 0, ['PET: da'])
run('busy too long', ['--mode', 'none', '--busy', '9'], ['--mock', 'MOCK', '--yes'], 1, ['unexpected answer'])
run('wrong 2fa code', ['--mode', 'device'], ['--mock', 'MOCK', '--yes', '--code', '000000'], 1,
    ['Code geprüft: server error'])
run('s2k_fo', ['--mode', 'none', '--proto', 's2k_fo'], ['--mock', 'MOCK', '--yes'], 0, ['PET: da'])
run('ios6 delegates', ['--mode', 'none'], ['--mock', 'MOCK', '--yes', '--ios6-delegates'], 0,
    ['delegate com.apple.madrid: status 0', 'delegate com.apple.facetime: status 0'])
run('bad server proof', ['--mode', 'none', '--bad-m2'], ['--mock', 'MOCK', '--yes'], 1, ['server proof wrong'])
run('capital letters and a space in the apple id', ['--mode', 'none'], ['--mock', 'MOCK', '--yes', '--user', ' Test@Example.COM '], 0, ['PET: da'])
run('unknown user', ['--mode', 'none'], ['--mock', 'MOCK', '--yes', '--user', 'x@example.com'], 1, ['ec -20101'])
# dry run: anisette from the mock, gsa base stays gsa.apple.com -> must stop before sending
run('dry run stops before apple', ['--mode', 'none'], ['--anisette', 'MOCK/anisette'], 0,
    ['STOP: Das wäre der erste Kontakt mit Apple', 'https://gsa.apple.com/grandslam/GsService2', 'Ergebnis: stopped before sending'])
print('\n%s' % ('all mock runs passed' if not fails else '%d failed' % fails))
sys.exit(1 if fails else 0)
