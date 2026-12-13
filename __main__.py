import logging
import os
from beacon import Beacon, serve

logging.basicConfig(level=logging.INFO, format='%(message)s')
role = os.environ['ROLE']
upstream = (os.environ['UPSTREAM_IP'], int(os.environ['UPSTREAM_PORT'])) if role == 'public' else None
app = Beacon(role, os.environ['SLOT'], os.environ['LABEL'], os.environ['RELEASE_SHA'], upstream)
serve(app, os.environ['LISTEN_IP'], int(os.environ['PORT']))
