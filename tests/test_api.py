from auth_server_playground import keys
from auth_server_playground.settings import signing_algorithms
from auth_server_playground.store import current_document


def active_kids(app):
    with app.app_context():
        return {
            alg: keys.active_kid(alg) for alg in signing_algorithms(current_document())
        }


def test_rotate_keys(app, testapp):
    old = active_kids(app)
    res = testapp.post_json("/admin/api/keys/rotate", {})
    new = active_kids(app)
    assert res.json == {"keys": [{"alg": alg, "kid": kid} for alg, kid in new.items()]}
    assert all(new[alg] != old[alg] for alg in old)


def test_rotate_keys_needs_json(app, testapp):
    old = active_kids(app)
    testapp.post("/admin/api/keys/rotate", {}, status=415)
    assert active_kids(app) == old
