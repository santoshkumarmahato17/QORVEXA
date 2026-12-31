import subprocess
import requests
import localpkg.absent, localpkg.valid
import urllib3
from fake_vendor_sdk import client
from localpkg.missing import build
from localpkg.valid import healthy


def _unused_helper():
    return "no callers"


def duplicate_one(value):
    return value + 1


def _duplicate_two(value):
    return value + 1


def run(source):
    healthy()
    missing_helper()
    eval(source)
    exec(source)
    subprocess.Popen(source, shell=True)
    return duplicate_one(1)


def nested_ranges():
    for left in range(2):
        for right in range(2):
            print(left, right)
