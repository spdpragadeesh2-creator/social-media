"""Unit tests for IntraSocial OOP domain models."""

from __future__ import annotations

import pytest

from intrasocial.models import Comment, Message, Post, PostVisibility, User, UserRole


def test_user_validation_and_roles() -> None:
    user = User(
        username="Alice.Chen",
        display_name="Alice Chen",
        department="Engineering",
        role=UserRole.ADMIN,
        x25519_public_key="abc12345678901234567",
        ed25519_public_key="def12345678901234567",
    )
    assert user.username == "alice.chen"
    assert user.has_role(UserRole.ADMIN)
    assert user.can_moderate()
    assert ":" in user.public_key_fingerprint()

    with pytest.raises(ValueError):
        User(username="a!")


def test_post_visibility_and_edit() -> None:
    eng_author = User(id="usr_1", username="alice", department="Engineering", role=UserRole.MEMBER)
    eng_peer = User(id="usr_2", username="bob", department="Engineering", role=UserRole.MEMBER)
    hr_user = User(id="usr_3", username="carol", department="HR", role=UserRole.MEMBER)
    mod_user = User(id="usr_4", username="mod", department="Operations", role=UserRole.MODERATOR)

    post = Post(
        author_id=eng_author.id,
        author_username=eng_author.username,
        author_display_name=eng_author.display_name,
        title="Internal Infra Update",
        content="Deploying new LAN cache.",
        tags=["#Infra", "LAN", "infra"],
        visibility=PostVisibility.DEPARTMENT,
        department="Engineering",
    )
    assert post.tags == ["infra", "lan"]
    assert post.can_view(eng_author)
    assert post.can_view(eng_peer)
    assert not post.can_view(hr_user)
    assert post.can_view(mod_user)
    assert post.can_modify(eng_author)
    assert not post.can_modify(eng_peer)
    assert post.can_modify(mod_user)

    post.edit_content(title="Updated Infra Plan")
    assert post.title == "Updated Infra Plan"


def test_comment_and_message_validation() -> None:
    author = User(id="usr_1", username="alice", role=UserRole.MEMBER)
    other = User(id="usr_2", username="bob", role=UserRole.MEMBER)
    cmt = Comment(post_id="pst_1", author_id=author.id, content="Looks good.")
    assert cmt.can_delete(author)
    assert not cmt.can_delete(other)

    with pytest.raises(ValueError):
        Comment(post_id="", author_id=author.id, content="Missing post")

    msg = Message(
        sender_id="usr_1",
        recipient_id="usr_2",
        ciphertext_b64="Y2lwaGVy",
        nonce_b64="bm9uY2U=",
        salt_b64="c2FsdA==",
        signature_b64="c2ln",
    )
    assert msg.to_dict()["ciphertext_b64"] == "Y2lwaGVy"
