"""The RSA signing key for ID tokens: created on first use, encrypted at rest, rotatable."""

import json

from django.db import IntegrityError, transaction
from django.utils import timezone
from jwcrypto import jwk

from accounts.crypto import decrypt, encrypt


def _create_key():
    from .models import SigningKey

    key = jwk.JWK.generate(kty="RSA", size=2048)
    kid = key.thumbprint()
    public = {**json.loads(key.export_public()), "kid": kid, "alg": "RS256", "use": "sig"}
    return SigningKey.objects.create(
        kid=kid, private_key_encrypted=encrypt(key.export_private()), public_jwk=public
    )


def _active_key():
    from .models import SigningKey

    key = SigningKey.objects.filter(is_active=True).first()
    if key is None:
        try:
            with transaction.atomic():
                key = _create_key()
        except IntegrityError:  # another worker created it at the same moment
            key = SigningKey.objects.get(is_active=True)
    return key


def signing_jwk():
    return jwk.JWK.from_json(decrypt(_active_key().private_key_encrypted))


def verification_jwk(kid):
    """The public key for `kid`, including retired ones."""
    from .models import SigningKey

    key = SigningKey.objects.filter(kid=kid).first()
    return jwk.JWK(**key.public_jwk) if key else None


def public_jwks():
    from .models import SigningKey

    _active_key()
    return {"keys": list(SigningKey.objects.values_list("public_jwk", flat=True))}


@transaction.atomic
def rotate(withdraw_old=False):
    """Start signing with a new key. Old tokens still verify, unless the old keys are withdrawn (leak)."""
    from .models import SigningKey

    if withdraw_old:
        SigningKey.objects.all().delete()
    else:
        SigningKey.objects.filter(is_active=True).update(
            is_active=False, retired_at=timezone.now(), private_key_encrypted=""
        )
    return _create_key()
