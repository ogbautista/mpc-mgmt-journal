from mpcframework.network.authentication_protocol import AuthenticationProtocol


class ClientAuthenticationProtocol(AuthenticationProtocol):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.nodeinfo['role'] = 'CLIENT'
