import logging
import socket
import types
import selectors
import math
import struct
import time
import numpy as np

from mpcframework.spdz.mpc_types import sint
from mpcframework.utils.type_conversion import array2bytes, bytes2array
from mpcframework.network.mpcs.authenticated_channel import AuthenticatedChannel
from config import FP_LENGTH

logger = logging.getLogger('MpNetwork')

BASE_PORT = 1301
BINT_SIZE = int(FP_LENGTH / 8)  # adjustments needed if this size is different to 16 bytes
MAX_TX_PKT_SIZE = 192000
tsleep = 0.005

def get_bytes(val):
    res = b''
    if isinstance(val, str):
        res = val.encode()
    elif isinstance(val, int):
        res = val.to_bytes(BINT_SIZE, 'big')
    elif isinstance(val, sint):
        res = val.share.to_bytes(BINT_SIZE, 'big') + val.mac.to_bytes(BINT_SIZE, 'big')
    elif isinstance(val, bytes):
        res = val
    else:
        raise TypeError
    return res


class MpNetwork:
    localhost = True

    def __init__(self, sig_sk):  # Server side connections
        self.__name = 'TCP P2P'
        self._myId = 0
        self._sgk = sig_sk
        self._server_socket = None
        self._sel = selectors.DefaultSelector()
        # self._sockets = list()
        self._connections = dict()
        self._nparties = None
        self._maxparties = None
        self._peers_ntwk = dict()
        self.port = BASE_PORT
        # This value is used to keep track of initial setup of the network (that should be the largest case)
        # self._all_sockets = dict()
        self._all_conns = dict()

        self._server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # verify that the port is not in use
        while True:
            try:
                self._server_socket.bind(('', self.port))
                logger.debug('bound to port {}'.format(self.port))
                break
            except OSError:
                logger.debug('could not bind to port {}, trying with the next one'.format(self.port))
                self.port += 1

    @property
    def name(self):
        return self.__name

    @property
    def myId(self):
        return self._myId

    @property
    def nparties(self):
        return self._nparties

    def setup(self, myId, npeers, peers):
        self._myId = myId
        self._nparties = npeers + 1
        self.maxparties = self.nparties
        self._peers_ntwk = peers
        logger.info('assigned to MPC set with party ID: {}'.format(myId))
        if myId < self.nparties:
            self._server_socket.listen()
            logger.info("listening for client side connections from peers on port {}...".format(self.port))
            # self._server_socket.setblocking(False)  # no need in any case
            self._sel.register(self._server_socket, selectors.EVENT_READ, data=None)
            if not self.localhost:
                self.ip2id = dict()
                for i in range(myId, self.nparties):
                    ip = peers[i]['ip-address']
                    self.ip2id[ip] = i

        if myId > 1:  # Client side connections
            for i in range(1, myId):
                peer_addr = (peers[i]['ip-address'], peers[i]['port'])
                logger.info('attempting connection to party {} at {}'.format(i, peer_addr))
                sockt = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                # sockt.setblocking(False)
                sockt.settimeout(10)
                if sockt.connect_ex(peer_addr):
                    logger.error('could \xabnot\xbb connect to party {} at {}'.format(i, peer_addr))
                events = selectors.EVENT_WRITE
                # events = selectors.EVENT_READ | selectors.EVENT_WRITE
                data = types.SimpleNamespace(id=i, addr=peer_addr)
                self._sel.register(sockt, events, data=data)

        clients = set()
        servers = set()
        connections = clients | servers
        while len(connections) < (self.nparties - 1):
            events = self._sel.select(timeout=None)
            # print('Events:', events)
            for key, mask in events:
                if key.data is None:
                    self._accept_connection(key.fileobj, clients)
                    connections |= clients
                elif key.data.id == 0:
                    self._update_connection_id(key, clients)
                    connections |= clients
                else:
                    self._verify_connection(key, mask, servers)
                    connections |= servers
        assert len(self._connections) == (self.nparties - 1), \
            "{} registered sockets are expected. Current count is {}".format(self.nparties - 1, len(self._connections))
        return True

    def _accept_connection(self, server_socket, clients):
        sockt, addr = server_socket.accept()
        # sockt.setblocking(False)
        logger.debug('received connection request from {}'.format(addr))
        if self.localhost:
            data = types.SimpleNamespace(id=0, addr=addr)
        else:
            _id = self.ip2id(addr[0])
            aconn = self._setup_authenticated_channel(sockt, _id)
            data = types.SimpleNamespace(id=_id, addr=addr, conn=aconn)
            self._update_client_list(_id, addr, clients)
        self._sel.register(sockt, selectors.EVENT_READ, data=data)

    def _update_connection_id(self, key, clients):
        sockt = key.fileobj
        data = key.data
        _id = int.from_bytes(sockt.recv(2, socket.MSG_WAITALL), 'little')
        # TODO: require this party to also send a msg with their ID for validation?
        data.id = _id
        data.conn = self._setup_authenticated_channel(sockt, _id)
        self._update_client_list(_id, data.addr, clients)

    def _update_client_list(self, _id, addr, clients):
        clients |= {_id}
        logger.info("accepted connection from party {} at {}".format(_id, addr))
        if len(clients) == (self.nparties - self.myId):
            logger.info("all peer's server side socket connections have been completed")
            self._sel.unregister(self._server_socket)

    def _verify_connection(self, key, mask, servers):
        global tsleep
        sockt = key.fileobj
        data = key.data
        if mask & selectors.EVENT_WRITE:
            try:
                addr = sockt.getpeername()  # No error is interpreted as socket connected to remote party
                if self.localhost:
                    sockt.sendall((self.myId).to_bytes(2, 'little'))
                    # TODO: require the remote party to also send a msg with their ID for validation?
                data.conn = self._setup_authenticated_channel(sockt, data.id)
                self._sel.unregister(sockt)  # TODO: See if an update is possible without unregistering
                self._sel.register(sockt, selectors.EVENT_READ, data=data)
                servers |= {data.id}
                logger.info("connected to party {} at {}".format(data.id, data.addr))
                tsleep = 0.005
            except OSError as e:
                logger.error('could \xabnot\xbb establish connection with party {} at {}'
                             .format(data.id, data.addr)
                )
                if tsleep >= 0.04:
                    print('\xbb remote socket could be closed, press ENTER to retry... ')
                    input('')
                    sockt.connect_ex(data.addr)
                else:
                    logger.info('retrying after {} ms'.format(tsleep*1000))
                    time.sleep(tsleep)
                    tsleep *= 2
                    sockt.connect_ex(data.addr)

            if len(servers) == (self.myId - 1):
                logger.info("all peer's client side socket connections have been completed")

    def _setup_authenticated_channel(self, sockt, _id):
        try:
            kwargs = {
                'sockt': sockt,
                'lsk': self._sgk,
                'rid': _id,
                'rvk': self._peers_ntwk[_id]['vfk'],
            }
        except KeyError as e:
            print('peers_ntwk:', self._peers_ntwk)
            logger.error('key error {}'.format(e))
            raise KeyError
        authchan = AuthenticatedChannel(**kwargs)
        self._connections[_id] = authchan
        self._all_conns[_id] = authchan
        return authchan

    def send(self, data, unpack=False):
        bstring = b''
        if isinstance(data, list):
            if unpack:
                if isinstance(data[0], sint):
                    unpacked = []
                    for v in data:
                        unpacked.append(v.share)
                        unpacked.append(v.mac)
                    data = unpacked
            bstring = array2bytes(data)
        else:
            bstring = get_bytes(data)
            if len(bstring) == 0:
                return
        # print('sending msg of length:', len(bstring))
        # for conn in self._connections:
        #     conn.send(bstring)
        size = len(bstring)
        self.sendmp(size.to_bytes(3, 'little'), suffix='unsigned')
        chunk = bstring
        for _ in range(math.ceil(size/MAX_TX_PKT_SIZE)):
            self.sendmp(chunk[:MAX_TX_PKT_SIZE], suffix='unsigned')
            chunk = chunk[MAX_TX_PKT_SIZE:]
        self.sendmp(bstring, suffix='signature-only')

    def sendmp(self, bstring, suffix='signed'):
        signed = (suffix == 'signed')
        for i in range(self.nparties - 1):
            peer_id = ((self.myId + i) % self.nparties ) + 1
            conn = self._connections[peer_id]
            if suffix == 'signature-only':
                conn.sendsignature(bstring)
            else:
                conn.send(bstring, signed=signed)

    def receive(self):
        recv_from = set()
        # accumulator = []
        while len(recv_from) < (self._nparties - 1):
            events = self._sel.select(timeout=None)
            for key, mask in events:
                if (mask & selectors.EVENT_READ) and (key.data.id not in recv_from):
                    # TODO: change this so that this party can receive partial streams from each peer
                    # and the sockets can be set to non-blocking
                    conn = key.data.conn
                    msg = conn.recv()
                    if not msg:
                        conn.close()
                        return
                    party_values = bytes2array(msg)
                    recv_from |= {key.data.id}
                    if len(recv_from) == 1:
                        accumulator = party_values.copy()
                    else:
                        accumulator = np.add(accumulator, party_values)
        return accumulator.tolist()

    def receive_list(self, inPairs=True):
        receive_list = self.receive()
        if inPairs:
            list_a = receive_list[::2]  # odds
            list_b = receive_list[1::2]  # evens
        else:
            listmid = int(len(receive_list) / 2)
            list_a = receive_list[:listmid]
            list_b = receive_list[listmid:]
        return list_a, list_b

    def close(self):
        for i in range(1, self.nparties + 1):
            if i == self.myId:
                continue
            self._all_conns[i].close()
        self._server_socket.close()

    def set_nparties(self, nparties):
        assert nparties <= self.maxparties, \
            "The number of parties indicated ({}) is more than the initial number of parties".format(nparties)
        connections = {}
        for i in range(1, nparties + 1):
            if i == self.myId:
                continue
            connections[i] = self._all_conns[i]
        self._nparties = nparties
        self._connections = connections
