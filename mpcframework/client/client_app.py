"""
Client node for a skeleton MPC application.

The client nodes receive the IP addresses of the MPC nodes from a coordination/management server.
A consumer client requests a new MPC task through the coordination/management servers. Then, the source
clients receive shares of raw materials to mask their inputs and outsource them securely to the MPC servers.
"""

import os
import logging
import types
import math
import numpy as np
import pandas as pd

from mpcframework.utils.type_conversion import FEconv


logger = logging.getLogger('ClientApp')
fbits = 12


class TurbineApp:

    def __init__(self, outsnetwork=None, **params):
        # TODO: Subclass the PMPnetwork to create an outsourcing network with the methods for input protocol
        self._outsnetwork = outsnetwork
        # TODO: param.p should come from the management server
        self.param = types.SimpleNamespace(p=1, fb=fbits)
        self.dsize = (0,)
        self.load_dataset(params.get('basefolder', None))

    @property
    def outsnetwork(self):
        return self._outsnetwork

    @outsnetwork.setter
    def outsnetwork(self, network):
        self._outsnetwork = network

    def load_dataset(self, basefolder=None):
        logger.info('loading dataset...')
        self.ds = pd.DataFrame(np.ones((28, 28)))
        self.dsize = self.ds.shape
        logger.info('loaded dataset with {} samples'.format(self.ds.shape))

    def outsource_data(self):
        if not self.outsnetwork:
            logger.warning('MPC network not set')
            return
        logger.info('securely outsourcing {}x{} dataset...'.format(self.ds.shape[0], self.ds.shape[1]))

        ofs = np.zeros((28, 28))
        sf = np.ones((28, 28))

        scaled_eng_data = sf * (self.ds.to_numpy() + ofs)
        converter = FEconv(fsize=self.param.p)
        bint_data = converter.float2FpInteger(scaled_eng_data, self.param.fb)
        bint_size = math.ceil(math.log2(self.param.p) / 8)

        self.outsnetwork.sendInputs(bint_data.flatten(), bint_size)

    def close(self):
        self.outsnetwork.close()
