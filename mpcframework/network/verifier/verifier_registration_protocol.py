from ..registration_protocol import RegistrationProtocol


class VerifierRegistrationProtocol(RegistrationProtocol):

    def __init__(self):
        super().__init__()
        self.nodeinfo.attrs = {
            'location': 'Miami',
        }
        self.nodeinfo.role = 'VERIFIER'
