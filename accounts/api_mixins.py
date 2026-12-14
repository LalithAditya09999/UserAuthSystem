class PublicAuthEndpoint:
    """For sign-in endpoints (password, email code, 2FA, Google, passkey).

    They ignore any Authorization header the client sends (an expired token must not block
    logging in again), but still answer bad credentials with 401 + WWW-Authenticate,
    which DRF only does when the view names an authentication scheme.
    """

    authentication_classes = []

    def get_authenticate_header(self, request):
        return 'Bearer realm="api"'
