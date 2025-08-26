import logging
import types
import selectors

from mpcframework.network.secure_session_channel import SecureSessionChannel

logger = logging.getLogger('PmpNetwork')


class PmpNetwork:

    def __init__(self, nodename, **kwargs):
        self.nodename = nodename
        self.nserver = 0
        if 'remotetype' in kwargs:
            self.remotetype = kwargs['remotetype']
        else:
            self.remotetype = 'MPC'
        self.connections = dict()
        self._sel = selectors.DefaultSelector()
        self.fullyconnected = False

    def establishSecureConnections(self, srvr_conn_info):
        nconnections = 0
        for _id, conn_info in srvr_conn_info.items():
            self.nserver += 1
            schan = SecureSessionChannel(**conn_info, remotetype=self.remotetype)
            if not schan.establishConnection():
                continue  # could not establish network communication with this server
            nconnections += 1
            schan.initiateAuthentication(self.nodename)
            data = types.SimpleNamespace(id=_id, channel=schan)
            self._sel.register(schan.mysocket, selectors.EVENT_READ, data=data)

        registeredIds = list()
        while len(self.connections) < nconnections:
            events = self._sel.select(timeout=None)
            for key, mask in events:
                data = key.data
                if data.id not in registeredIds:
                    msg = data.channel.receiveData()
                    if msg.get('result', '') == 'ok':
                        self.connections[data.id] = data.channel
                        registeredIds.append(data.id)
                        logger.debug('established secure communication with {} server {}'
                                     .format(self.remotetype, data.id)
                        )
                    else:
                        nconnections -= 1

        if nconnections < self.nserver:
            logger.warning('could not establish secure communication with all {} servers'
                           .format(self.remotetype)
            )
            return 1
        logger.info('established secure communication with all {} servers'.format(self.remotetype))
        self.fullyconnected = True
        return 0

    def sendtoall(self, data):
        for conn in self.connections.values():
            conn.sendData(data)

    def receivefromall(self, binary=False):
        data = dict()
        pending_channels = list(self.connections.keys())
        # Check for byte string arrived in the previous packet
        for chan_id in pending_channels.copy():
            channel = self.connections[chan_id]
            if len(channel.rxbuffer) != 0:
                data[chan_id] = channel.receiveData(binary)
                pending_channels.remove(chan_id)
        while pending_channels:
            events = self._sel.select(timeout=None)
            for key, mask in events:
                socktinfo = key.data
                if socktinfo.id in pending_channels:
                    data[socktinfo.id] = socktinfo.channel.receiveData(binary)
                    pending_channels.remove(socktinfo.id)
        return data

    @classmethod
    def setup(cls, nodename, srvr_conn_info, **kwargs):
        netobj = cls(nodename, **kwargs)
        netobj.establishSecureConnections(srvr_conn_info)
        return netobj

    def close(self):
        for conn in self.connections.values():
            conn.close()
