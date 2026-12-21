"""Generates docs/media/verify-{light,dark}.svg: how Detent installs a driver."""
import os
M = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'media', '')
THEMES = {
    'light': dict(bg='#DCDFD8', ink='#1E2320', mute='#58615B', plate='#F7F7F2', line='#C9CFC6', onink='#F7F7F2',
                  ok='#1E7A57', edge='rgba(30,35,32,.10)', pend='#838C84'),
    'dark': dict(bg='#1D201E', ink='#E8EBE5', mute='#9BA49D', plate='#272B28', line='#363B37', onink='#1D201E',
                 ok='#52C394', edge='rgba(255,255,255,.07)', pend='#778078'),
}
STEPS = [
    ('Find', ['Four sources,', 'matched by', 'hardware ID']),
    ('Confirm', ['The exact list, in', "the helper's own", 'window. You click.']),
    ('Fetch', ['Straight from the', 'source, into an', 'admin-only folder']),
    ('Verify', ['Every file must', 'match a Microsoft-', 'signed catalog']),
    ('Install', ['One at a time, on', 'exactly the device', 'you chose']),
    ('Journal', ['Before and after', 'are recorded, so', 'Undo can roll back']),
]
W, H, Y = 960, 266, 104
X = [88 + i * 156.8 for i in range(6)]

def svg(c):
    o = []
    a = o.append
    a(f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" aria-labelledby="t d">')
    a('<title id="t">How Detent installs a driver</title>')
    a('<desc id="d">Six steps. 1, Find: the app, without admin rights, asks four sources for drivers that match this PC by hardware ID. '
      "2, Confirm: the elevated helper shows the exact list in its own window and you click. 3, Fetch: files come straight from the source into an admin-only folder. "
      '4, Verify: every file must match a Microsoft-signed catalog. 5, Install: one at a time, on exactly the device you chose. '
      '6, Journal: before and after are recorded, so Undo can roll back.</desc>')
    a('<style>'
      "text{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI Variable Text','Segoe UI',system-ui,Helvetica,Arial,sans-serif}"
      f'.h{{font-size:15px;font-weight:600;fill:{c["ink"]}}}.b{{font-size:12.5px;fill:{c["mute"]}}}'
      f'.c{{font-size:12px;font-weight:500;fill:{c["mute"]}}}.n{{font-size:13px;font-weight:600;fill:{c["ink"]}}}'
      '.run{stroke-dasharray:784;stroke-dashoffset:0;animation:run 9s cubic-bezier(.45,0,.3,1) infinite}'
      '@keyframes run{0%{stroke-dashoffset:784}6%{stroke-dashoffset:784}72%{stroke-dashoffset:0}100%{stroke-dashoffset:0}}'
      '@media (prefers-reduced-motion:reduce){.run{animation:none}}'
      '</style>')
    a(f'<rect width="{W}" height="{H}" rx="24" fill="{c["bg"]}"/>')
    # the two plates: the app (no admin rights) and the elevated helper
    a(f'<rect x="{X[0]-46}" y="{Y-40}" width="92" height="80" rx="40" fill="{c["plate"]}" stroke="{c["edge"]}"/>')
    a(f'<rect x="{X[1]-46}" y="{Y-40}" width="{X[5]-X[1]+92}" height="80" rx="40" fill="{c["plate"]}" stroke="{c["edge"]}"/>')
    a(f'<text class="c" x="{X[0]}" y="{Y-56}" text-anchor="middle">App · no admin rights</text>')
    a(f'<text class="c" x="{(X[1]+X[5])/2}" y="{Y-56}" text-anchor="middle">Helper · elevated, and the only part that is</text>')
    # the rim, unrolled: a track, and a jade band that runs along it
    a(f'<path d="M{X[0]} {Y}H{X[5]}" stroke="{c["line"]}" stroke-width="1.4" fill="none"/>')
    a(f'<path class="run" d="M{X[0]} {Y}H{X[5]}" stroke="{c["ok"]}" stroke-width="7" stroke-linecap="round" fill="none"/>')
    for i, x in enumerate(X):
        if i == 1:      # the click: the knob, filled
            a(f'<circle cx="{x}" cy="{Y}" r="18" fill="{c["ink"]}"/>')
            a(f'<text x="{x}" y="{Y+4.6}" text-anchor="middle" style="font-size:13px;font-weight:600;fill:{c["onink"]}">2</text>')
        else:
            a(f'<circle cx="{x}" cy="{Y}" r="17.25" fill="{c["plate"]}" stroke="{c["pend"]}" stroke-width="1.5"/>')
            a(f'<text class="n" x="{x}" y="{Y+4.6}" text-anchor="middle">{i+1}</text>')
        title, lines = STEPS[i]
        a(f'<text class="h" x="{x}" y="{Y+72}" text-anchor="middle">{title}</text>')
        for k, ln in enumerate(lines):
            a(f'<text class="b" x="{x}" y="{Y+93+k*17}" text-anchor="middle">{ln}</text>')
    a('</svg>')
    return '\n'.join(o) + '\n'

for name, c in THEMES.items():
    open(M + f'verify-{name}.svg', 'w').write(svg(c))
    print('wrote', name)
