"""
Functions used to convert between floating point numbers to integers that are
their scaled-up representation.

Requires that `numpy` be installed within the Python environment.
"""

import struct
import numpy as np


class FEconv():
    P = 1

    def __init__(self, fsize=2):
        self.P = fsize

    def float2FpInteger(self, inData, fb=8):
        """
        Convert from float to fixed point represented as integer.

        The input element or list/arrray of elements is scaled up by multiplying by
        2^fb and then rounded to the nearest integer.

        Parameters
        ----------

        inData : float, list, numpy.ndarray
            The float or list/array of float (integers as well) to be scaled-up to
            a fixed point representation

        Returns
        -------
        int, numpy.ndarray
            The fixed point representation of the input value or array of values
        """

        if isinstance(inData,int) or isinstance(inData, float):
            return round(inData*(2**fb))
        elif isinstance(inData, list) or type(inData) == np.ndarray:
            inData = np.array(inData)
            if inData.dtype == int or inData.dtype == float:
                return ( (inData*(2**fb)).round() ).astype(int)
        print('float2FpInteger: invalid data type for convertion to integer as fixed point representation')
        return None


    def fpInteger2float(self, inData, fb=8, signed=False):
        """
        Converts from fixed point represented as an integer to a float.

        The input numeric value or array is downscaled by 2^fb.

        Parameters
        ----------
        inData : int, list, numpy.ndarray
            The integer or list/array of integers to be converted back to float

        Returns
        -------
        float, numpy.ndarray
            The input object downscaled the fb number of bits.
        """

        try:
            if isinstance(inData, int):
                if signed:
                    inData = inData - self.P if inData > self.P//2 else inData
                return inData/2**fb
            elif isinstance(inData, list) or type(inData) == np.ndarray:
                if signed:
                    inData = np.array(inData)
                    mask = inData > self.P//2
                    inData[mask] = inData[mask] - self.P
                return np.array(inData)/2**fb
            else:
                raise TypeError
        except TypeError:
                print('fpInteger2float: input data must be either integer, list or numpy array of integers')


"""
Converts a list or numpy array of large integers (8 or 16 bytes) to a byte string
"""
def array2bytes(array, bintsize=16):
    print('array2bytes called')
    if isinstance(array, list):
        upper = np.array(array)
    elif isinstance(array, np.ndarray):
        upper = array.flatten()
    else:
        raise TypeError
    if bintsize == 16:
        lower = upper.copy()
        lowmask = 2**64 - 1
        upper = upper >> 64
        lower = lower & lowmask
        nelem = 2*upper.size
        bigint8s = np.empty((nelem,), dtype=object)  # int should work but gives error in the statement below
        # OverflowError: Python int too large to convert to C long
        bigint8s[::2] = upper
        bigint8s[1::2] = lower
    elif bintsize == 8:
        bigint8s = upper.copy()
        nelem = upper.size
    else:
        raise ValueError
    data = tuple(bigint8s)
    bstring = struct.pack('!{}Q'.format(nelem), *data)
    return bstring


"""
Converts a byte string to a numpy array of elements of size 'bintsize'in bytes
"""
def bytes2array(bstring, bintsize=16):
    nelem = len(bstring) // 8
    bigint8s = struct.unpack('!{}Q'.format(nelem), bstring)
    if bintsize == 16:
        upper = np.array(bigint8s[::2], dtype=object)
        lower = np.array(bigint8s[1::2], dtype=object)
        array = np.add(upper << 64, lower)
    elif bintsize == 8:
        array = np.array(bigint8s)
    else:
        raise ValueError
    return array
