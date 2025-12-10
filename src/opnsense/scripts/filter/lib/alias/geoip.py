"""
    Copyright (c) 2016-2025 Ad Schellevis <ad@opnsense.org>
    All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice,
     this list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above copyright
     notice, this list of conditions and the following disclaimer in the
     documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
    INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
    AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
    AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
    OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
    POSSIBILITY OF SUCH DAMAGE.
"""
import csv
import datetime
import gzip
import tempfile
import os
import ipaddress
import time
import ujson
import requests
import zipfile
import syslog
from hashlib import md5
from email.message import EmailMessage
from configparser import ConfigParser
from .base import BaseContentParser

ZIP_MAGIC_BYTES = b"\x1F\x8B"
GZIP_MAGIC_BYTES = b"\x50\x4B\x03\x04"

class GEOIP(BaseContentParser):
    _updater_conf = '/usr/local/etc/filter_geoip.conf'
    _stats_output = '/usr/local/share/GeoIP/alias.stats'
    _target_dir = '/usr/local/share/GeoIP/alias'
    _src_hash_file = '/usr/local/share/GeoIP/alias._source_hash.md5'

    @classmethod
    def process_zip(cls, tmp_stream, result):
        # zip file, usually MaxMind
        try:
            with zipfile.ZipFile(tmp_stream, mode='r', compression=zipfile.ZIP_DEFLATED) as zf:
                # fetch zip file contents
                file_handles = dict()
                for item in zf.infolist():
                    if item.file_size > 0:
                        filename = os.path.basename(item.filename)
                        file_handles[filename] = item
                        if filename.lower().find('locations-en.csv') > -1:
                            result['locations_filename'] = filename
                        elif filename.lower().find('ipv4.csv') > -1:
                            result['address_sources']['IPv4'] = filename
                        elif filename.lower().find('ipv6.csv') > -1:
                            result['address_sources']['IPv6'] = filename
                # only process geo ip data when archive contains country definitions
                if result['locations_filename'] is not None:
                    dt = datetime.datetime(*file_handles[result['locations_filename']].date_time).isoformat()
                    result['timestamp'] = dt
                    country_codes = dict()
                    # parse geoname_id to country code map
                    locations = zf.open(file_handles[result['locations_filename']]).read()
                    for line in locations.decode().split('\n'):
                        parts = line.split(',')
                        if len(parts) > 4 and parts[0].isdigit():
                            if len(parts[4]) >= 1:
                                country_codes[parts[0]] = parts[4]
                            elif parts[2] == 'EU':
                                country_codes[parts[0]] = parts[2]
                    # process all details into files per country / protocol
                    for proto in ['IPv4', 'IPv6']:
                        if result['address_sources'][proto] is not None:
                            output_handles = dict()
                            country_blocks = zf.open(file_handles[result['address_sources'][proto]]).read()
                            for line in country_blocks.decode().split('\n'):
                                parts = line.split(',')
                                if len(parts) > 1 and parts[1] in country_codes:
                                    country_code = country_codes[parts[1]]
                                    if country_code not in output_handles:
                                        output_handles[country_code] = open(
                                            '%s/%s-%s'%(cls._target_dir, country_code,proto), 'w'
                                        )
                                        result['file_count'] += 1
                                    output_handles[country_code].write("%s\n" % parts[0])
                                    result['address_count'] += 1
                            for country_code in output_handles:
                                output_handles[country_code].close()
        except zipfile.BadZipFile as e:
            syslog.syslog(syslog.LOG_ERR, 'geoip update failed : %s' % e)


    @classmethod
    def process_gzip(cls, tmp_stream, result):
        # gzip file, usually ipinfo
        try:
            with gzip.open(tmp_stream,'rt') as f:
                output_handles = dict()
                network_field = None
                country_field = None
                for idx, record in enumerate(csv.reader(f, delimiter=',', quotechar='"')):
                    if idx == 0:
                        network_field = record.index('network') if 'network' in record else None
                        country_field = record.index('country_code') if 'country_code' in record else None
                        result['timestamp'] = datetime.datetime.now().isoformat()
                    elif network_field is None or country_field is None:
                        syslog.syslog(syslog.LOG_ERR, 'geoip update unknown gzip format')
                        break
                    else:
                        country_code = record[country_field]
                        proto = 'IPv6' if record[network_field].find(':') > 0 else 'IPv4'
                        this_handle = "%s-%s" % (country_code, proto)
                        if this_handle not in output_handles:
                            output_handles[this_handle] = open('%s/%s'%(cls._target_dir, this_handle), 'w')
                            result['file_count'] += 1
                        output_handles[this_handle].write("%s\n" % record[network_field])
                        result['address_count'] += 1
                for country_code in output_handles:
                    output_handles[country_code].close()
        except gzip.BadGzipFile as e:
            syslog.syslog(syslog.LOG_ERR, 'geoip update failed : %s' % e)


    @classmethod
    def _source_url(cls):
        url = None
        if os.path.exists(cls._updater_conf):
            cnf = ConfigParser()
            cnf.read(cls._updater_conf)
            if cnf.has_section('settings') and cnf.has_option('settings', 'url'):
                url = cnf.get('settings', 'url').strip()
        return url

    @classmethod
    def _source_hash(cls):
        uri = cls._source_url()
        if uri:
            return md5(uri.encode()).hexdigest()
    @classmethod
    def _source_hash(cls):
        uri = cls._source_url()
        if uri:
            return md5(uri.encode()).hexdigest()

    @classmethod
    def detect_filetype(cls,stream, filename=None):
     """
     Detect file type using magic number and (optionally) filename extension.
     Returns: "zip", "gzip", or "unknown".
     """
     # --- MAGIC NUMBER CHECK ---
     stream.seek(0)
     magic = stream.read(4)
     stream.seek(0)
     is_gzip_magic = magic.startswith(ZIP_MAGIC_BYTES)
     is_zip_magic  = magic.startswith(GZIP_MAGIC_BYTES)
     # If magic indicates type → always trust magic over filename
     if is_zip_magic:
         # print("Zip Magic")
         return "zip"
     if is_gzip_magic:
         # print("GZIP magic")
         return "gzip"
     # --- EXTENSION CHECK ---
     if filename:
         lower = filename.lower()
         if lower.endswith(".zip"):
             return "zip"
         if lower.endswith(".gz"):
             return "gzip"
     return "unknown"
    
    @classmethod
    def _update(cls):
        url = cls._source_url()
        if not os.path.exists(cls._target_dir):
            os.makedirs(cls._target_dir)
        result = {
            'address_count': 0 ,
            'file_count': 0,
            'timestamp': None,
            'locations_filename': None,
            'address_sources': {'IPv4': None, 'IPv6': None}
        }
        if url is not None and url.lower().startswith('http'):
            # flush data from remote url to temp file and unpack from there
            with tempfile.NamedTemporaryFile() as tmp_stream:
                try:
                    r = requests.get(url)
                except Exception as e:
                    syslog.syslog(syslog.LOG_ERR, 'geoip update failed : %s' % e)
                    return result
                if r.status_code == 200:
                    msg = EmailMessage()
                    msg["Content-Disposition"] = r.headers.get("Content-Disposition", '')
                    filename = msg.get_filename()
                    # --------------------------------------
                    # If no filename in header, try fallback using URL itself
                    if not filename:
                        filename = os.path.basename(url.split("?")[0]) or ""                    
                    tmp_stream.write(r.content)
                    filetype = cls.detect_filetype(tmp_stream, filename)
                    tmp_stream.seek(0)
                    if filetype == "zip":
                        syslog.syslog(syslog.LOG_NOTICE, "ZIP detected, processing...")
                        cls.process_zip(tmp_stream, result)
                        open(cls._src_hash_file, 'w').write(cls._source_hash())
                    elif filetype == "gzip":
                        syslog.syslog(syslog.LOG_NOTICE, "GZIP detected, processing...")
                        cls.process_gzip(tmp_stream, result)
                        open(cls._src_hash_file, 'w').write(cls._source_hash())
                    else:
                        syslog.syslog(syslog.LOG_ERR, f"Unknown file type for filename '{filename}'")
                else:
                    syslog.syslog(syslog.LOG_ERR,
                                  'geoip update failed : %s [http_code: %s]' % (r.text.replace('\n', ''), r.status_code)
                    )

        open(cls._stats_output,'w').write(ujson.dumps(result))
        return result

    def __init__(self, proto='IPv4', **kwargs):
        super().__init__(**kwargs)
        self._proto = proto.split(',')

    def download(self):
        return self._update()

    def source_changed(self):
        if os.path.isfile(self._src_hash_file):
            return open(self._src_hash_file).read() != self._source_hash()
        return True

    def iter_addresses(self, country):
        do_update = True
        if os.path.isfile('%s/NL-IPv4' % self._target_dir):
            fstat = os.stat('%s/NL-IPv4' % self._target_dir)
            if (time.time() - fstat.st_mtime) < (86400 - 90) and fstat.st_size > 1024 and not self.source_changed():
                do_update = False
        if do_update:
            syslog.syslog(
                syslog.LOG_NOTICE,
                'geoip updated (files: %(file_count)d lines: %(address_count)d)' % self._update()
            )

        for proto in self._proto:
            geoip_filename = "%s/%s-%s" % ( self._target_dir, country, proto)
            if os.path.isfile(geoip_filename):
                with open(geoip_filename) as f_in:
                    for address in f_in:
                        try:
                            ipaddress.ip_network(address.strip(), strict=False)
                            yield address.strip()
                        except (ipaddress.AddressValueError, ValueError):
                            pass
