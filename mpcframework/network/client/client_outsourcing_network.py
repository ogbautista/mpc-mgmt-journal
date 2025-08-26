import logging
import math
import struct
import numpy as np

from mpcframework.network.pmp_network import PmpNetwork

logger = logging.getLogger('ClientOutsourcingNetwork')


class ClientOutsourcingNetwork(PmpNetwork):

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

    def sendInputs(self, values, bintsize):
        logger.info('waiting for mask shares from the MPC servers...')
        # The total number of masks sent as an integer by the MPC servers in advance
        groupcount = self.receivefromall(binary=True)
        ns = len(groupcount)
        idx = tuple(groupcount.keys())[0]
        count = int.from_bytes(groupcount[idx], 'little')  # assume the count is the same from all servers
        startidx = 0
        received = 0
        logger.info('receiving shares for {} masks from {} servers...'.format(count, ns))
        # The MPC servers agree on a chunk size so as to not overwhelm the client
        while received < count:
            masks = self.receiveMasks()
            received += len(masks)
            valsubset = values[startidx:received].flatten()
            startidx = received
            masked = np.mod(valsubset - masks, self.p)
            self.sendVector(masked)

    def sendVector(self, values):  # Adapt this method for values with 8 or less bytes
        if isinstance(values, list):
            values = np.array(values)
        elif not isinstance(values, np.ndarray):
            raise TypeError
            return
        # TODO: save this as a separate utility function
        logger.info('sending {} masked values'.format(len(values)))
        upper = values.copy()
        lower = values.copy()
        lowmask = 2**64 - 1
        upper = upper >> 64
        lower = lower & lowmask
        nelem = 2*upper.size
        bigint8s = np.empty((nelem,), dtype=object)
        bigint8s[::2] = upper
        bigint8s[1::2] = lower
        data = tuple(bigint8s)
        bstring = struct.pack('!{}Q'.format(nelem), *data)
        self.sendtoall(bstring)

    def receiveMasks(self):
        servers_data = self.receivefromall(binary=True)
        nelem = 0
        accumulator = np.empty((0,), dtype=object)
        for data in servers_data.values():
            if not nelem:
                nelem = len(data) // 8
            bigint8s = struct.unpack('!{}Q'.format(nelem), data)
            upper = np.array(bigint8s[::2], dtype=object)
            lower = np.array(bigint8s[1::2], dtype=object)
            single_srvr_vals = np.add(upper << 64, lower)
            if accumulator.size:
                accumulator = np.add(accumulator, single_srvr_vals)
            else:
                accumulator = np.concatenate((accumulator, single_srvr_vals))
        logger.debug('received {} masks from the MPC servers'.format(accumulator.size))
        return accumulator
