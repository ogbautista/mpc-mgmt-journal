import logging
import math
import struct
# import json
import numpy as np

from mpcframework.utils.type_conversion import bytes2array
from mpcframework.network.pmp_network import PmpNetwork

logger = logging.getLogger('VerifierCollectingNetwork')


class VerifierCollectingNetwork(PmpNetwork):
    # TODO: refactor this class considering ClientOutsourcingNetwork
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.p = kwargs.pop('modulus', 1)

    @property
    def p(self):
        return self._p

    @p.setter
    def p(self, value):
        self._p = value
        self.bigintsize = math.ceil(math.log2(self.p) / 8)

    def receiveOutputs(self):
        logger.info('waiting for the results...')
        # The first message contains the key shares as well as the result's dimension size
        preamble = self.receivefromall()  # this message is a dict
        ns = len(preamble)
        alpha = 0
        shape = None
        nelem = None

        for _id, d in preamble.items():
            if not shape:
                shape = d.get('shape', None)
            if not nelem:
                nelem = d.get('count', None)
            if d:
                alpha += int.from_bytes(d['ks'], 'big')
            else:
                logger.warning('empty response from {} server {}'.format(self.remotetype, _id))
        alpha = alpha % self.p
        if not shape:
            shape = (nelem, 1)
        if len(shape) == 1:
            shape.append(1)  # single column
        retval = {
            'shape': shape,
            'alpha': alpha,
            'modulus': self.p,
        }
        logger.info('receiving results with size {}x{} from {} servers...'.format(shape[0], shape[1], ns))

        retval['results'] = np.empty((0,), dtype=object)
        retval['macs'] = np.empty((0,), dtype=object)

        for label in ['results', 'macs']:
            servers_data = self.receivefromall(binary=True)
            for _id, data in servers_data.items():
                if data:
                    accumulator = retval[label]
                    bigint8s = struct.unpack('!{}Q'.format(2*nelem), data)
                    upper = np.array(bigint8s[::2], dtype=object)
                    lower = np.array(bigint8s[1::2], dtype=object)
                    server_shares = np.add(upper << 64, lower)
                    if accumulator.size:
                        accumulator = np.add(accumulator, server_shares)
                    else:
                        accumulator = np.concatenate((accumulator, server_shares))
                    retval[label] = accumulator
                else:
                    logger.warning('empty message from {} server {}'.format(self.remotetype, _id))
        response = {
            'm-type': 'ack',
            'count': nelem,
        }
        logger.info('received results from all servers')
        self.sendtoall(response)  # This response should be individual per server
        retval['results'] = np.mod(retval['results'], self.p)
        retval['macs'] = np.mod(retval['macs'], self.p)
        return retval
