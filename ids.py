"""A small Snort-style signature engine."""

import ipaddress
import re
from dataclasses import dataclass, field
