import logging
import socket
import math
import ed25519

logger = logging.getLogger('AuthenticatedChannel')

# MAX_PKT_SIZE = 2048
MAX_TX_PKT_SIZE = 192000


class AuthenticatedChannel:

    def __init__(self, sockt, lsk, rid, rvk):
        # self.myId = lid
        self.peerId = rid
        self.socket = sockt
        self.sgk = ed25519.SigningKey(lsk)
        self.vfk = ed25519.VerifyingKey(rvk)

    def send(self, data, signed=True):
        size = len(data)
        chunk = data
        for _ in range(math.ceil(size/MAX_TX_PKT_SIZE)):
            self.socket.sendall(chunk[:MAX_TX_PKT_SIZE])
            chunk = chunk[MAX_TX_PKT_SIZE:]
        if signed:
            self.sendsignature(data)

    def sendsignature(self, data):
        sig = self.sgk.sign(data)
        self.socket.sendall(sig)

    def recv(self):
        bstring = self.socket.recv(3)
        length = int.from_bytes(bstring, 'little')
        data = self._receive_nbytes(length)
        # receive the signature
        if data:
            signature = self._receive_nbytes(64)
            # verify correct signature
            try:
                self.vfk.verify(signature, data)
                return data
            except ed25519.BadSignatureError:
                logger.warning('Message from party {} failed signature verification'.format(self.peerId))
        return b''  # this will cause the port to be closed and the execution should stop

    def _receive_nbytes(self, nbytes):
        rbytes = 0
        data= b''
        while rbytes < nbytes:
            data += self.socket.recv(nbytes-rbytes, socket.MSG_WAITALL)  # option used in non-blocking mode?
            rbytes = len(data)
        return data

    def close(self):
        self.socket.close()
        logger.debug('closed connection to party {}'.format(self.peerId))
