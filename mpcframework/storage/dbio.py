import io
import sqlite3
from urllib.request import pathname2url
import numpy as np

# Defines and registers functions to read np.arrays and big integers directly from the DB
def convert_array(blob):
    fdata = io.BytesIO(blob)
    fdata.seek(0)
    # allow_pickle is necessary for arrays with elements of type 'Object'
    return np.load(fdata, allow_pickle = True)

# Converts TEXT to np.array
sqlite3.register_converter("array", convert_array)
sqlite3.register_converter(
             "int", lambda b: int(b, 16 if b[:2] == b'0x' else 10))


def load_ml_model(db_fname):
    print("Loading ML model coefficients from \'{}\'... "
        .format(db_fname), end='', flush=True)
    model = dict()
    params = dict()
    try:
        fname = 'file:{}?mode=ro'.format(pathname2url(db_fname))
        conn = sqlite3.connect(fname, detect_types=sqlite3.PARSE_DECLTYPES, uri=True)
        cur = conn.cursor()

        cur.execute('SELECT * from general_parameters')
        params = dict(zip(['P', 'fbits', 'kbits'], cur.fetchone()))

        cur.execute('SELECT * from model_weights')
        records = cur.fetchall()

        coef_names = []
        coef_shares = []
        coef_macs = []
        y_intercept = 0

        for record in records:
            if record[0] == 'y_intercept':
                y_intc_share = record[1]
                y_intc_mac = record[2]
            else:
                coef_names.append(record[0])
                coef_shares.append(record[1])
                coef_macs.append(record[2])

        model['coef_names'] = coef_names
        model['coef_shares'] = np.array(coef_shares).reshape(-1,1)
        model['coef_macs'] = np.array(coef_macs).reshape(-1,1)
        model['y_intc_share'] = np.array(y_intc_share).reshape(1,1)
        model['y_intc_mac'] = np.array(y_intc_mac).reshape(1,1)
        print('done!')

    except sqlite3.OperationalError as e:
        print('error: {}'.format(e))
    conn.close()
    return model, params
