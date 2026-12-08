"""Streamlit interactive web interface for IntraSocial."""

from __future__ import annotations

import html
from datetime import datetime
from typing import Any

import streamlit as st

from intrasocial.client import ApiClientError, AsyncIntraSocialClient, run_async
from intrasocial.config import get_settings
from intrasocial.ui.styles import RESPONSIVE_CSS

DEPARTMENTS = ["General", "Engineering", "Operations", "Product", "Security", "Finance", "HR"]


def _format_ts(iso_value: str) -> str:
    try:
        dt = datetime.fromisoformat(iso_value.replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        return iso_value


def _init_session_state() -> None:
    defaults: dict[str, Any] = {
        "token": None,
        "user": None,
        "keypair": None,
        "nav_tab": "Feed",
        "feed_loaded": False,
        "feed_items": [],
        "feed_cursor": None,
        "feed_has_more": False,
        "feed_filter_dept": "All",
        "feed_filter_tag": "",
        "selected_peer": None,
        "expanded_comments": set(),
    }
    for key, val in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = val


def _get_client(api_base_url: str) -> AsyncIntraSocialClient:
    return AsyncIntraSocialClient(base_url=api_base_url, token=st.session_state.token)


def _render_auth_screen(client: AsyncIntraSocialClient) -> None:
    st.markdown(
        """
        <div class="intra-header">
            <div class="intra-brand">IntraSocial</div>
            <div class="intra-subtitle">
                Private LAN Internal Network | End-to-End Encrypted Direct Messaging
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    tab_login, tab_register = st.tabs(["Sign In", "Create Account"])

    with tab_login:
        with st.form("login_form", clear_on_submit=False):
            username = st.text_input("Username", placeholder="e.g. alice.chen")
            password = st.text_input("Password", type="password", placeholder="Enter password")
            submitted = st.form_submit_button("Sign In", use_container_width=True, type="primary")
            if submitted:
                try:
                    data, keypair = run_async(client.login(username.strip(), password))
                    st.session_state.token = data["access_token"]
                    st.session_state.user = data["user"]
                    st.session_state.keypair = keypair
                    st.session_state.feed_items = []
                    st.session_state.feed_cursor = None
                    st.session_state.feed_loaded = False
                    st.session_state.nav_tab = "Feed"
                    st.rerun()
                except ApiClientError as exc:
                    st.error(exc.detail)
                except Exception as exc:
                    st.error(f"Authentication failed: {exc}")

    with tab_register:
        st.caption(
            "An X25519 encryption keypair and Ed25519 signing keypair are generated locally on registration. "
            "The first account registered in a workspace is assigned the Admin role."
        )
        with st.form("register_form", clear_on_submit=False):
            reg_username = st.text_input("Username (3-32 chars)", placeholder="e.g. jordan.lee")
            reg_display = st.text_input("Display Name", placeholder="e.g. Jordan Lee")
            reg_dept = st.selectbox("Department", DEPARTMENTS)
            reg_bio = st.text_input("Role / Short Bio (optional)", max_chars=280)
            reg_password = st.text_input(
                "Password (minimum 8 characters)", type="password", key="reg_pw"
            )
            reg_confirm = st.text_input("Confirm Password", type="password", key="reg_pw2")
            reg_submit = st.form_submit_button(
                "Create Encrypted Account", use_container_width=True, type="primary"
            )
            if reg_submit:
                if reg_password != reg_confirm:
                    st.error("Passwords do not match.")
                elif len(reg_password) < 8:
                    st.error("Password must be at least 8 characters long.")
                else:
                    try:
                        data, keypair = run_async(
                            client.register(
                                username=reg_username.strip(),
                                password=reg_password,
                                display_name=reg_display.strip() or reg_username.strip(),
                                department=reg_dept,
                                bio=reg_bio.strip(),
                            )
                        )
                        st.session_state.token = data["access_token"]
                        st.session_state.user = data["user"]
                        st.session_state.keypair = keypair
                        st.session_state.feed_items = []
                        st.session_state.feed_cursor = None
                        st.session_state.feed_loaded = False
                        st.session_state.nav_tab = "Feed"
                        st.rerun()
                    except ApiClientError as exc:
                        st.error(exc.detail)
                    except Exception as exc:
                        st.error(f"Registration failed: {exc}")


def _render_navigation(user: dict[str, Any], unread_count: int, client: AsyncIntraSocialClient) -> None:
    st.markdown(
        f"""
        <div class="intra-header">
            <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:0.5rem;">
                <div>
                    <div class="intra-brand">IntraSocial</div>
                    <div class="intra-subtitle">
                        Signed in as <strong>{html.escape(user['display_name'])}</strong>
                        (@{html.escape(user['username'])}) &middot; {html.escape(user['department'])}
                    </div>
                </div>
                <div>
                    <span class="intra-badge">{html.escape(user['role'])}</span>
                    <span class="intra-badge-sec">E2EE Active</span>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    msg_label = f"Messages ({unread_count})" if unread_count > 0 else "Messages"
    is_privileged = user.get("role") in {"admin", "moderator"}

    nav_items = ["Feed", msg_label, "Directory", "Profile"]
    if is_privileged:
        nav_items.append("Admin")
    nav_items.append("Sign Out")

    cols = st.columns(len(nav_items))
    for col, label in zip(cols, nav_items):
        target = "Messages" if label.startswith("Messages") else label
        is_current = st.session_state.nav_tab == target
        btn_type = "primary" if is_current else "secondary"
        if col.button(label, key=f"nav_{target}", use_container_width=True, type=btn_type):
            if target == "Sign Out":
                try:
                    run_async(client.logout())
                except Exception:
                    pass
                st.session_state.token = None
                st.session_state.user = None
                st.session_state.keypair = None
                st.session_state.feed_items = []
                st.session_state.feed_cursor = None
                st.session_state.feed_loaded = False
                st.rerun()
            else:
                st.session_state.nav_tab = target
                st.rerun()


def _refresh_feed(client: AsyncIntraSocialClient) -> None:
    dept = st.session_state.feed_filter_dept
    tag = st.session_state.feed_filter_tag.strip() or None
    batch = run_async(
        client.fetch_feed_batch(
            cursor=None,
            batch_size=10,
            department=None if dept == "All" else dept,
            tag=tag,
        )
    )
    st.session_state.feed_items = batch["items"]
    st.session_state.feed_cursor = batch["next_cursor"]
    st.session_state.feed_has_more = batch["has_more"]


def _render_feed_tab(client: AsyncIntraSocialClient, current_user: dict[str, Any]) -> None:
    with st.expander("Create New Post", expanded=False):
        with st.form("create_post_form", clear_on_submit=True):
            title = st.text_input("Title", max_chars=140, placeholder="Concise update title")
            content = st.text_area(
                "Content",
                max_chars=5000,
                height=110,
                placeholder="Share an announcement, technical note, or update...",
            )
            c1, c2 = st.columns(2)
            with c1:
                visibility = st.selectbox(
                    "Visibility",
                    ["company", "department"],
                    format_func=lambda v: "Company-Wide" if v == "company" else "Department Only",
                )
            with c2:
                tags_raw = st.text_input("Tags (comma separated)", placeholder="release, ops, security")

            post_btn = st.form_submit_button("Publish Post", use_container_width=True, type="primary")
            if post_btn:
                tags = [t.strip() for t in tags_raw.split(",") if t.strip()]
                try:
                    run_async(
                        client.create_post(
                            title=title,
                            content=content,
                            tags=tags,
                            visibility=visibility,
                            department=current_user["department"],
                        )
                    )
                    _refresh_feed(client)
                    st.success("Post published.")
                    st.rerun()
                except ApiClientError as exc:
                    st.error(exc.detail)

    f1, f2, f3 = st.columns([2, 2, 1])
    with f1:
        dept_options = ["All"] + DEPARTMENTS
        chosen_dept = st.selectbox(
            "Filter Department",
            dept_options,
            index=dept_options.index(st.session_state.feed_filter_dept)
            if st.session_state.feed_filter_dept in dept_options
            else 0,
        )
    with f2:
        chosen_tag = st.text_input(
            "Filter Tag", value=st.session_state.feed_filter_tag, placeholder="e.g. release"
        )
    with f3:
        st.markdown("<div style='height:1.7rem'></div>", unsafe_allow_html=True)
        if st.button("Apply", use_container_width=True):
            st.session_state.feed_filter_dept = chosen_dept
            st.session_state.feed_filter_tag = chosen_tag
            _refresh_feed(client)
            st.rerun()

    if not st.session_state.feed_items:
        st.info("No posts match the current filter. Publish the first update above.")
        return

    for post in st.session_state.feed_items:
        with st.container(border=True):
            vis_label = "Company" if post["visibility"] == "company" else f"Dept: {post['department']}"
            tags_html = "".join(
                f"<span class='intra-badge'>#{html.escape(t)}</span>" for t in post.get("tags", [])
            )
            st.markdown(
                f"""
                <div style="display:flex; justify-content:space-between; flex-wrap:wrap; gap:0.25rem;">
                    <div><strong>{html.escape(post['author_display_name'])}</strong>
                    <span class="intra-meta">@{html.escape(post['author_username'])}</span></div>
                    <div class="intra-meta">{html.escape(_format_ts(post['created_at']))}</div>
                </div>
                <div style="margin:0.35rem 0;">
                    <span class="intra-badge">{html.escape(vis_label)}</span>{tags_html}
                </div>
                <h4 style="margin:0.35rem 0 0.25rem 0;">{html.escape(post['title'])}</h4>
                """,
                unsafe_allow_html=True,
            )
            st.write(post["content"])

            a1, a2, a3 = st.columns([1, 1, 1])
            like_label = f"Unlike ({post['likes_count']})" if post["liked_by_me"] else f"Like ({post['likes_count']})"
            if a1.button(like_label, key=f"like_{post['id']}", use_container_width=True):
                res = run_async(client.toggle_like(post["id"]))
                post["liked_by_me"] = res["liked_by_me"]
                post["likes_count"] = res["likes_count"]
                st.rerun()

            is_open = post["id"] in st.session_state.expanded_comments
            cmt_label = f"Hide Comments ({post['comments_count']})" if is_open else f"Comments ({post['comments_count']})"
            if a2.button(cmt_label, key=f"cmts_{post['id']}", use_container_width=True):
                if is_open:
                    st.session_state.expanded_comments.discard(post["id"])
                else:
                    st.session_state.expanded_comments.add(post["id"])
                st.rerun()

            can_delete = (
                post["author_id"] == current_user["id"]
                or current_user["role"] in {"admin", "moderator"}
            )
            if can_delete:
                if a3.button("Delete", key=f"del_{post['id']}", use_container_width=True):
                    run_async(client.delete_post(post["id"]))
                    _refresh_feed(client)
                    st.rerun()

            if post["id"] in st.session_state.expanded_comments:
                comments = run_async(client.list_comments(post["id"]))
                st.divider()
                if not comments:
                    st.caption("No comments yet.")
                for c in comments:
                    st.markdown(
                        f"**{html.escape(c['author_display_name'])}** "
                        f"`@{html.escape(c['author_username'])}` "
                        f"<span class='intra-meta'>{html.escape(_format_ts(c['created_at']))}</span>",
                        unsafe_allow_html=True,
                    )
                    st.write(c["content"])
                with st.form(f"cmt_form_{post['id']}", clear_on_submit=True):
                    new_cmt = st.text_input("Write a comment", key=f"cmt_in_{post['id']}", max_chars=2000)
                    if st.form_submit_button("Post Comment", use_container_width=True):
                        if new_cmt.strip():
                            try:
                                run_async(client.create_comment(post["id"], new_cmt.strip()))
                                post["comments_count"] += 1
                                st.rerun()
                            except ApiClientError as exc:
                                st.error(exc.detail)

    if st.session_state.feed_has_more and st.session_state.feed_cursor:
        if st.button("Load More Posts", use_container_width=True):
            dept = st.session_state.feed_filter_dept
            tag = st.session_state.feed_filter_tag.strip() or None
            next_batch = run_async(
                client.fetch_feed_batch(
                    cursor=st.session_state.feed_cursor,
                    batch_size=10,
                    department=None if dept == "All" else dept,
                    tag=tag,
                )
            )
            st.session_state.feed_items.extend(next_batch["items"])
            st.session_state.feed_cursor = next_batch["next_cursor"]
            st.session_state.feed_has_more = next_batch["has_more"]
            st.rerun()


def _render_messages_tab(
    client: AsyncIntraSocialClient,
    current_user: dict[str, Any],
    users: list[dict[str, Any]],
) -> None:
    st.subheader("End-to-End Encrypted Direct Messages")
    st.caption(
        "Messages are encrypted and signed locally using X25519 ECDH, HKDF-SHA256, "
        "AES-256-GCM, and Ed25519 before leaving your browser session."
    )

    colleagues = [u for u in users if u["username"] != current_user["username"]]
    if not colleagues:
        st.info("No other colleagues have registered on this LAN workspace yet.")
        return

    usernames = [u["username"] for u in colleagues]
    default_idx = 0
    if st.session_state.selected_peer in usernames:
        default_idx = usernames.index(st.session_state.selected_peer)

    selected_username = st.selectbox(
        "Select Colleague",
        usernames,
        index=default_idx,
        format_func=lambda uname: next(
            (f"{u['display_name']} (@{u['username']} - {u['department']})" for u in colleagues if u["username"] == uname),
            uname,
        ),
    )
    st.session_state.selected_peer = selected_username

    thread = run_async(
        client.get_decrypted_conversation(
            own_id=current_user["id"],
            own_keys=st.session_state.keypair,
            peer_username=selected_username,
            mark_read=True,
        )
    )
    peer = thread["peer"]
    st.markdown(
        f"<div class='intra-meta'>Peer Key Fingerprint: <code>{html.escape(peer['key_fingerprint'])}</code></div>",
        unsafe_allow_html=True,
    )

    with st.container(border=True):
        if not thread["messages"]:
            st.caption("No encrypted messages in this conversation yet.")
        for msg in thread["messages"]:
            bubble_cls = "intra-msg-bubble-out" if msg["is_outgoing"] else "intra-msg-bubble-in"
            sig_label = "Verified" if msg["verified"] else "Unverified"
            sender_label = "You" if msg["is_outgoing"] else msg["sender_username"]
            st.markdown(
                f"""
                <div class="{bubble_cls}">
                    <div class="intra-meta">
                        <strong>{html.escape(sender_label)}</strong> &middot;
                        {html.escape(_format_ts(msg['created_at']))} &middot; {sig_label}
                    </div>
                    <div>{html.escape(msg['plaintext'])}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    with st.form("send_dm_form", clear_on_submit=True):
        body = st.text_area("Encrypted Message", height=80, placeholder="Write a confidential message...")
        c_send, c_refresh = st.columns([3, 1])
        send_clicked = c_send.form_submit_button("Send Encrypted Message", use_container_width=True, type="primary")
        refresh_clicked = c_refresh.form_submit_button("Refresh", use_container_width=True)
        if send_clicked and body.strip():
            try:
                run_async(
                    client.send_encrypted_message(
                        sender_id=current_user["id"],
                        sender_keys=st.session_state.keypair,
                        recipient_username=selected_username,
                        plaintext=body.strip(),
                    )
                )
                st.rerun()
            except ApiClientError as exc:
                st.error(exc.detail)
        elif refresh_clicked:
            st.rerun()


def _render_directory_tab(users: list[dict[str, Any]], current_user: dict[str, Any]) -> None:
    st.subheader("Organization Directory")
    search_term = st.text_input("Search by name, username, or department", "").strip().lower()
    filtered = [
        u
        for u in users
        if not search_term
        or search_term in u["display_name"].lower()
        or search_term in u["username"].lower()
        or search_term in u["department"].lower()
    ]
    for u in filtered:
        with st.container(border=True):
            c1, c2 = st.columns([3, 1])
            with c1:
                st.markdown(
                    f"**{html.escape(u['display_name'])}** (`@{html.escape(u['username'])}`) "
                    f"<span class='intra-badge'>{html.escape(u['department'])}</span>"
                    f"<span class='intra-badge'>{html.escape(u['role'])}</span>",
                    unsafe_allow_html=True,
                )
                if u.get("bio"):
                    st.write(u["bio"])
                st.caption(f"Key Fingerprint: {u['key_fingerprint']}")
            with c2:
                if u["username"] != current_user["username"]:
                    if st.button("Message", key=f"dir_msg_{u['username']}", use_container_width=True):
                        st.session_state.selected_peer = u["username"]
                        st.session_state.nav_tab = "Messages"
                        st.rerun()


def _render_profile_tab(client: AsyncIntraSocialClient, current_user: dict[str, Any]) -> None:
    st.subheader("Your Profile & Security Keys")
    st.caption(f"Public Key Fingerprint: {current_user['key_fingerprint']}")
    with st.form("profile_update_form"):
        display_name = st.text_input("Display Name", value=current_user["display_name"], max_chars=64)
        dept_idx = (
            DEPARTMENTS.index(current_user["department"])
            if current_user["department"] in DEPARTMENTS
            else 0
        )
        department = st.selectbox("Department", DEPARTMENTS, index=dept_idx)
        bio = st.text_area("Bio / Role Description", value=current_user.get("bio", ""), max_chars=280)
        if st.form_submit_button("Save Profile", use_container_width=True, type="primary"):
            try:
                updated = run_async(
                    client.update_my_profile(
                        display_name=display_name.strip(),
                        department=department,
                        bio=bio.strip(),
                    )
                )
                st.session_state.user = updated
                st.success("Profile updated.")
                st.rerun()
            except ApiClientError as exc:
                st.error(exc.detail)


def _render_admin_tab(
    client: AsyncIntraSocialClient,
    current_user: dict[str, Any],
    users: list[dict[str, Any]],
) -> None:
    st.subheader("Administration & External LAN Integrations")
    is_admin = current_user.get("role") == "admin"

    if is_admin:
        overview = run_async(client.fetch_admin_overview())

        st.markdown("#### Role Management")
        with st.form("role_update_form"):
            c1, c2 = st.columns(2)
            target_user = c1.selectbox("Colleague", [u["username"] for u in users])
            target_role = c2.selectbox("Role", ["member", "moderator", "admin"])
            if st.form_submit_button("Update Role", use_container_width=True):
                try:
                    run_async(client.update_user_role(target_user, target_role))
                    st.success(f"Updated {target_user} to {target_role}.")
                    st.rerun()
                except ApiClientError as exc:
                    st.error(exc.detail)

        st.markdown("#### Integration API Keys")
        with st.form("create_api_key_form", clear_on_submit=True):
            key_name = st.text_input("Service / Bot Name", placeholder="e.g. CI-Deploy-Notifier")
            if st.form_submit_button("Generate API Key", use_container_width=True):
                if key_name.strip():
                    created = run_async(client.create_api_key(key_name.strip()))
                    st.warning(
                        f"Store this key now; it will not be displayed again: {created['api_key']}"
                    )

        for key in overview["api_keys"]:
            k1, k2 = st.columns([4, 1])
            status_txt = "Active" if key["is_active"] else "Revoked"
            k1.write(f"`{key['name']}` ({status_txt}) - created {_format_ts(key['created_at'])}")
            if key["is_active"] and k2.button("Revoke", key=f"rev_{key['id']}", use_container_width=True):
                run_async(client.revoke_api_key(key["id"]))
                st.rerun()

        st.markdown("#### Outbound Webhooks")
        with st.form("create_webhook_form", clear_on_submit=True):
            w1, w2 = st.columns(2)
            wh_name = w1.text_input("Webhook Name", placeholder="e.g. Monitoring Bridge")
            wh_url = w2.text_input("Target URL", placeholder="http://192.168.1.50:9000/hook")
            wh_secret = st.text_input("HMAC Signing Secret", type="password")
            if st.form_submit_button("Register Webhook", use_container_width=True):
                try:
                    run_async(client.create_webhook(wh_name, wh_url, wh_secret))
                    st.success("Webhook registered.")
                    st.rerun()
                except ApiClientError as exc:
                    st.error(exc.detail)

        for hook in overview["webhooks"]:
            h1, h2 = st.columns([4, 1])
            h1.write(f"`{hook['name']}` -> `{hook['target_url']}` ({hook['event_type']})")
            if h2.button("Remove", key=f"del_wh_{hook['id']}", use_container_width=True):
                run_async(client.delete_webhook(hook["id"]))
                st.rerun()

        audit_logs = overview["audit_logs"]
    else:
        audit_logs = run_async(client.fetch_audit_logs(limit=50))

    st.markdown("#### Recent Security Audit Log")
    if audit_logs:
        st.dataframe(audit_logs, use_container_width=True, hide_index=True)
    else:
        st.caption("No audit events recorded yet.")


def main() -> None:
    st.set_page_config(
        page_title="IntraSocial - Internal LAN Platform",
        layout="centered",
        initial_sidebar_state="collapsed",
    )
    st.markdown(RESPONSIVE_CSS, unsafe_allow_html=True)
    _init_session_state()

    settings = get_settings()
    client = _get_client(settings.api_base_url)

    if not st.session_state.token or not st.session_state.keypair:
        _render_auth_screen(client)
        return

    try:
        dept = st.session_state.feed_filter_dept
        tag = st.session_state.feed_filter_tag.strip() or None
        snapshot = run_async(
            client.fetch_workspace_snapshot(
                department=None if dept == "All" else dept,
                tag=tag,
                batch_size=10,
            )
        )
    except ApiClientError as exc:
        if exc.status_code == 401:
            st.session_state.token = None
            st.session_state.user = None
            st.session_state.keypair = None
            st.warning("Your session expired. Please sign in again.")
            st.rerun()
        st.error(exc.detail)
        return
    except Exception as exc:
        st.error(f"Unable to reach IntraSocial API at {settings.api_base_url}: {exc}")
        return

    current_user = snapshot["me"]
    st.session_state.user = current_user
    if not st.session_state.feed_loaded:
        st.session_state.feed_items = snapshot["feed"]["items"]
        st.session_state.feed_cursor = snapshot["feed"]["next_cursor"]
        st.session_state.feed_has_more = snapshot["feed"]["has_more"]
        st.session_state.feed_loaded = True

    _render_navigation(current_user, snapshot["unread_count"], client)

    tab = st.session_state.nav_tab
    if tab == "Feed":
        _render_feed_tab(client, current_user)
    elif tab == "Messages":
        _render_messages_tab(client, current_user, snapshot["users"])
    elif tab == "Directory":
        _render_directory_tab(snapshot["users"], current_user)
    elif tab == "Profile":
        _render_profile_tab(client, current_user)
    elif tab == "Admin":
        _render_admin_tab(client, current_user, snapshot["users"])


if __name__ == "__main__":
    main()
