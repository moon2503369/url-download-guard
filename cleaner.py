import pyperclip
import time
import urllib.parse
import json
import threading
import logging
import re
import security_utils

class URLCleaner(threading.Thread):
    def __init__(self, log_callback, config_path="config.json", config=None):
        super().__init__()
        self.log_callback = log_callback
        self.config_path = config_path
        self.running = False
        self.enabled = True
        self.last_clipboard = ""
        if config is not None:
            self.config = config
            self.tracking_params = config.get("tracking_parameters", [])
        else:
            self.load_config()

    def load_config(self):
        try:
            self.config = security_utils.validate_config(self.config_path)
            self.tracking_params = self.config.get("tracking_parameters", [])
        except Exception:
            self.tracking_params = ["utm_source", "utm_medium", "utm_campaign"]

    def is_valid_url(self, text):
        # Basic URL detection
        regex = re.compile(
            r'^(?:http|ftp)s?://' # http:// or https://
            r'(?:(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+(?:[A-Z]{2,6}\.?|[A-Z0-9-]{2,}\.?)|' # domain...
            r'localhost|' # localhost...
            r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})' # ...or ip
            r'(?::\d+)?' # optional port
            r'(?:/?|[/?]\S+)$', re.IGNORECASE)
        return re.match(regex, text) is not None

    def clean_url(self, url):
        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qs(parsed.query)

        removed_count = 0
        new_params = {}

        for key, value in params.items():
            if key.lower() in self.tracking_params:
                removed_count += 1
            else:
                new_params[key] = value

        if removed_count > 0:
            new_query = urllib.parse.urlencode(new_params, doseq=True)
            cleaned_url = urllib.parse.urlunparse(parsed._replace(query=new_query))
            return cleaned_url, removed_count

        return url, 0

    def run(self):
        self.running = True
        self.last_clipboard = pyperclip.paste()

        while self.running:
            if self.enabled:
                try:
                    current_clipboard = pyperclip.paste()
                    if current_clipboard != self.last_clipboard:
                        if self.is_valid_url(current_clipboard):
                            cleaned_url, count = self.clean_url(current_clipboard)
                            if count > 0:
                                pyperclip.copy(cleaned_url)
                                self.last_clipboard = cleaned_url
                                self.log_callback(f"URL bereinigt: {count} Tracker entfernt.")
                            else:
                                self.last_clipboard = current_clipboard
                        else:
                            self.last_clipboard = current_clipboard
                except Exception as e:
                    logging.error(f"Fehler in URL-Wächter: {e}")

            time.sleep(0.5)

    def stop(self):
        self.running = False
