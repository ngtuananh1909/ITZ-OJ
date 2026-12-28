"""Enforce single active session per contestant and provide an admin-only /ip-monitor/ page."""

import html
import time

from django.contrib.auth import get_user_model, logout
from django.contrib.auth.signals import user_logged_in
from django.contrib.sessions.models import Session
from django.core.cache import cache
from django.http import HttpResponse, HttpResponseForbidden
from django.shortcuts import redirect
from django.urls import reverse

SESSION_CACHE_TTL = 60 * 60 * 24 * 7  # 7 days
CLUB_IP_KEY = 'itz_club_reference_ip'
SEEN_USERS_KEY = 'itz_ip_seen_users'
MAX_IP_HISTORY = 10


def _session_key(user_id: int) -> str:
    return f'itz_active_session:{user_id}'


def _ip_key(user_id: int) -> str:
    return f'itz_user_ip_info:{user_id}'


def get_client_ip(request) -> str:
    """Resolve real client IP behind Cloudflare Tunnel or Nginx."""
    cf_ip = request.META.get('HTTP_CF_CONNECTING_IP', '').strip()
    if cf_ip:
        return cf_ip
    xff = request.META.get('HTTP_X_FORWARDED_FOR', '').strip()
    if xff:
        return xff.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR', '').strip() or 'unknown'


def _record_user_ip(user_id: int, username: str, ip: str, kicked: bool = False) -> None:
    seen = cache.get(SEEN_USERS_KEY) or {}
    seen[str(user_id)] = username
    cache.set(SEEN_USERS_KEY, seen, timeout=SESSION_CACHE_TTL)

    info = cache.get(_ip_key(user_id)) or {
        'username': username,
        'current_ip': ip,
        'history': [],
        'last_seen': 0,
        'kicks': 0,
    }
    info['username'] = username
    info['current_ip'] = ip
    info['last_seen'] = int(time.time())
    if kicked:
        info['kicks'] = info.get('kicks', 0) + 1
    history = info.get('history', [])
    if not history or history[0] != ip:
        history = [ip] + [h for h in history if h != ip]
        info['history'] = history[:MAX_IP_HISTORY]
    cache.set(_ip_key(user_id), info, timeout=SESSION_CACHE_TTL)


def on_user_logged_in(sender, request, user, **kwargs):
    if user.is_staff or user.is_superuser:
        return
    if not request.session.session_key:
        request.session.save()
    new_key = request.session.session_key
    old_key = cache.get(_session_key(user.id))
    kicked = False
    if old_key and old_key != new_key:
        Session.objects.filter(session_key=old_key).delete()
        kicked = True
    cache.set(_session_key(user.id), new_key, timeout=SESSION_CACHE_TTL)
    _record_user_ip(user.id, user.username, get_client_ip(request), kicked=kicked)


def _format_ago(ts: int) -> str:
    if not ts:
        return '-'
    diff = max(0, int(time.time()) - ts)
    if diff < 60:
        return f'{diff}s trước'
    if diff < 3600:
        return f'{diff // 60}p trước'
    return f'{diff // 3600}h trước'


def _render_ip_monitor(request) -> HttpResponse:
    user = getattr(request, 'user', None)
    if user is None or not user.is_authenticated:
        return redirect(f"{reverse('auth_login')}?next=/ip-monitor/")
    if not (user.is_staff or user.is_superuser):
        return HttpResponseForbidden('403 Forbidden — Admin only.')

    admin_ip = get_client_ip(request)
    if request.method == 'POST' and request.POST.get('action') == 'set_club_ip':
        cache.set(CLUB_IP_KEY, admin_ip, timeout=SESSION_CACHE_TTL)
        return redirect('/ip-monitor/')
    if request.method == 'POST' and request.POST.get('action') == 'clear_logs':
        seen = cache.get(SEEN_USERS_KEY) or {}
        for uid in seen:
            cache.delete(_ip_key(int(uid)))
        cache.delete(SEEN_USERS_KEY)
        return redirect('/ip-monitor/')

    club_ip = cache.get(CLUB_IP_KEY)
    if not club_ip:
        club_ip = admin_ip
        cache.set(CLUB_IP_KEY, club_ip, timeout=SESSION_CACHE_TTL)

    seen = cache.get(SEEN_USERS_KEY) or {}
    # Include all non-staff users in DB so admin can see who hasn't logged in yet too
    User = get_user_model()
    rows = []
    suspicious_count = 0
    for u in User.objects.filter(is_staff=False, is_superuser=False).order_by('username'):
        info = cache.get(_ip_key(u.id))
        if not info:
            rows.append((False, f"""
                <tr style="color:#6b7280;">
                    <td><b>{html.escape(u.username)}</b></td>
                    <td>-</td>
                    <td>Chưa hoạt động</td>
                    <td>0</td>
                    <td>-</td>
                    <td>-</td>
                </tr>"""))
            continue
        cur_ip = info.get('current_ip', 'unknown')
        kicks = info.get('kicks', 0)
        is_foreign = cur_ip != club_ip
        if is_foreign:
            suspicious_count += 1
        row_style = 'background:#fee2e2;color:#991b1b;font-weight:600;' if is_foreign else ''
        status = '⚠️ IP LẠ' if is_foreign else '✅ Khớp IP CLB'
        hist = ', '.join(html.escape(x) for x in info.get('history', []))
        rows.append((is_foreign, f"""
            <tr style="{row_style}">
                <td><b>{html.escape(u.username)}</b></td>
                <td><code>{html.escape(cur_ip)}</code></td>
                <td>{status}</td>
                <td style="text-align:center;">{kicks}</td>
                <td>{_format_ago(info.get('last_seen', 0))}</td>
                <td><small>{hist}</small></td>
            </tr>"""))

    # Sort suspicious (foreign IP) rows to the top
    rows.sort(key=lambda r: (0 if r[0] else 1))
    table_body = '\n'.join(r[1] for r in rows) or '<tr><td colspan="6">Chưa có thí sinh.</td></tr>'

    csrf_token = request.META.get('CSRF_COOKIE', '')
    if not csrf_token:
        from django.middleware.csrf import get_token
        csrf_token = get_token(request)

    body = f"""<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta http-equiv="refresh" content="10">
<title>IP Monitor — ITZ-OJ Admin</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 0; background: #f8fafc; color: #0f172a; }}
  header {{ background: linear-gradient(90deg, #0d47a1 0%, #1976d2 55%, #00a8ff 100%); color: #fff; padding: 14px 24px; display: flex; justify-content: space-between; align-items: center; }}
  header a {{ color: #fff; text-decoration: none; font-weight: 600; }}
  main {{ max-width: 1100px; margin: 20px auto; padding: 0 16px; }}
  .bar {{ background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 14px 18px; display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between; margin-bottom: 16px; }}
  .btn {{ background: #1565c0; color: #fff; border: none; border-radius: 6px; padding: 8px 12px; cursor: pointer; font-weight: 600; }}
  .btn-gray {{ background: #64748b; }}
  .badge-red {{ background: #dc2626; color: #fff; padding: 3px 9px; border-radius: 999px; font-size: 13px; font-weight: 700; }}
  .badge-green {{ background: #16a34a; color: #fff; padding: 3px 9px; border-radius: 999px; font-size: 13px; font-weight: 700; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; border-radius: 10px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.06); }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid #e2e8f0; text-align: left; font-size: 14px; }}
  th {{ background: #0d47a1; color: #fff; }}
  code {{ background: rgba(0,0,0,0.06); padding: 2px 6px; border-radius: 4px; }}
</style>
</head>
<body>
<header>
  <div><b>ITZ-OJ — Giám sát IP thí sinh (Chỉ Admin)</b></div>
  <div><a href="/">← Về trang chủ</a></div>
</header>
<main>
  <div class="bar">
    <div>
      IP chuẩn CLB: <code>{html.escape(club_ip)}</code> &nbsp;|&nbsp;
      IP hiện tại của bạn: <code>{html.escape(admin_ip)}</code> &nbsp;|&nbsp;
      {f'<span class="badge-red">⚠️ {suspicious_count} IP lạ</span>' if suspicious_count else '<span class="badge-green">✅ Tất cả khớp IP</span>'}
    </div>
    <div style="display:flex;gap:8px;">
      <form method="post" action="/ip-monitor/">
        <input type="hidden" name="csrfmiddlewaretoken" value="{html.escape(csrf_token)}">
        <input type="hidden" name="action" value="set_club_ip">
        <button class="btn" type="submit">Đặt IP máy tôi làm chuẩn</button>
      </form>
      <form method="post" action="/ip-monitor/">
        <input type="hidden" name="csrfmiddlewaretoken" value="{html.escape(csrf_token)}">
        <input type="hidden" name="action" value="clear_logs">
        <button class="btn btn-gray" type="submit">Reset log IP</button>
      </form>
    </div>
  </div>
  <table>
    <thead>
      <tr>
        <th>Tài khoản</th>
        <th>IP hiện tại</th>
        <th>Trạng thái</th>
        <th>Đá máy cũ</th>
        <th>Hoạt động</th>
        <th>Lịch sử IP</th>
      </tr>
    </thead>
    <tbody>
      {table_body}
    </tbody>
  </table>
  <p style="color:#64748b;font-size:12px;margin-top:10px;">Tự động làm mới mỗi 10 giây. Chỉ tài khoản staff/admin mới xem được trang này.</p>
</main>
</body>
</html>"""
    return HttpResponse(body)


class SingleSessionMiddleware:
    """Kick previous device session on new login + track real IP + serve admin /ip-monitor/."""

    def __init__(self, get_response):
        self.get_response = get_response
        user_logged_in.connect(on_user_logged_in, dispatch_uid='itz_single_session_login')

    def __call__(self, request):
        user = getattr(request, 'user', None)
        if user is not None and user.is_authenticated and not (user.is_staff or user.is_superuser):
            _record_user_ip(user.id, user.username, get_client_ip(request), kicked=False)

        if request.path in ('/ip-monitor', '/ip-monitor/'):
            return _render_ip_monitor(request)

        if user is not None and user.is_authenticated and not (user.is_staff or user.is_superuser):
            active_key = cache.get(_session_key(user.id))
            current_key = request.session.session_key
            if active_key and current_key and active_key != current_key:
                logout(request)
                return redirect(f"{reverse('auth_login')}?kicked=1")
            if not active_key and current_key:
                cache.set(_session_key(user.id), current_key, timeout=SESSION_CACHE_TTL)
        return self.get_response(request)
