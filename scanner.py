#!/usr/bin/env python3

import argparse
import json
import platform
import queue
import random
import re
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TELEGRAM_CHANNEL = '@MicroLab_SecZero'

DNS_RANGE_PROVIDERS = [
    {'name': 'Iran Information Technology Company PJSC', 'ranges': [
        '2.179.56.0/22', '2.179.168.0/24', '2.180.254.0/23', '2.181.184.0/22', '2.181.192.0/23', '2.181.222.0/23', '2.182.40.0/22', '2.182.172.0/24',
        '2.182.174.0/24', '2.182.255.0/24', '2.183.56.0/22', '2.185.254.0/23', '2.187.64.0/19', '2.187.252.0/24', '2.187.253.0/24', '2.187.254.0/23',
        '2.188.2.0/23', '2.188.4.0/24', '2.188.6.0/24', '2.188.8.0/24', '2.188.10.0/24', '2.188.12.0/22', '2.188.18.0/23', '2.188.20.0/24',
        '2.188.24.0/22', '2.188.28.0/23', '2.188.31.0/24', '2.188.48.0/21', '2.188.56.0/22', '2.188.60.0/23', '2.188.64.0/21', '2.188.77.0/24',
        '2.188.78.0/23', '2.188.178.0/24', '2.188.181.0/24', '2.188.186.0/24', '2.188.191.0/24', '2.189.0.0/24', '2.189.4.0/23', '2.189.7.0/24',
        '2.189.26.0/23', '2.189.45.0/24', '2.189.59.0/24', '2.189.61.0/24', '2.189.62.0/23', '2.189.75.0/24', '2.189.76.0/22', '2.189.186.0/24',
        '2.189.189.0/24', '78.38.237.0/24', '78.38.239.0/24', '78.38.240.0/23', '78.38.242.0/24', '78.38.244.0/23', '78.38.247.0/24', '78.38.255.0/24',
        '78.39.128.0/24', '78.39.152.0/24', '80.191.24.0/24', '85.185.45.0/24', '195.146.32.0/20', '195.146.48.0/23', '195.146.51.0/24', '195.146.52.0/22',
        '195.146.56.0/23', '195.146.58.0/24', '195.146.59.0/24', '195.146.60.0/23', '195.146.62.0/24', '217.218.127.0/24', '217.218.155.0/24', '217.218.165.0/24',
    ]},
    {'name': 'Telecommunication Infrastructure Company', 'ranges': [
        '2.188.0.0/23', '2.188.5.0/24', '2.188.7.0/24', '2.188.9.0/24', '2.188.11.0/24', '2.188.16.0/23', '2.188.21.0/24', '2.188.22.0/23',
        '2.188.30.0/24', '2.188.44.0/22', '2.188.62.0/23', '2.188.76.0/24', '2.188.80.0/20', '2.188.96.0/19', '2.188.128.0/19', '2.188.176.0/23',
        '2.188.179.0/24', '2.188.180.0/24', '2.188.182.0/23', '2.188.184.0/23',
    ]},
    {'name': 'Mobin Net Communication Company', 'ranges': [
        '2.188.32.0/21', '5.201.128.0/19', '5.201.160.0/21', '5.201.168.0/22', '5.201.174.0/23', '5.201.176.0/20', '37.98.68.0/22', '37.98.72.0/21',
        '37.98.112.0/21', '37.156.16.0/21', '37.156.24.0/22', '37.156.28.0/23', '37.156.30.0/23', '45.83.12.0/22', '45.95.88.0/22', '45.143.252.0/22',
        '45.248.164.0/22', '46.36.100.0/23', '46.36.102.0/24', '46.36.106.0/24', '178.131.0.0/18', '178.131.64.0/19', '178.131.96.0/20', '178.131.112.0/21',
        '178.131.128.0/18', '185.22.30.0/23', '185.49.106.0/23', '185.103.84.0/22', '185.135.228.0/22', '185.136.100.0/22', '185.162.40.0/22', '185.175.76.0/22',
        '185.176.32.0/22', '185.182.220.0/22', '185.255.98.0/23', '188.211.0.0/20', '188.212.240.0/21',
    ]},
    {'name': 'Respina Networks & Beyond PJSC', 'ranges': [
        '2.188.40.0/22', '2.188.72.0/22', '2.188.160.0/21', '2.188.170.0/24', '2.188.192.0/19', '2.188.224.0/22', '2.188.228.0/24', '2.188.230.0/23',
        '2.188.232.0/23', '2.188.235.0/24', '2.188.236.0/23', '2.188.239.0/24', '2.189.64.0/22', '2.189.84.0/22', '2.189.88.0/21', '2.189.160.0/21',
        '2.189.170.0/23', '2.189.172.0/22', '5.160.0.0/21', '5.160.8.0/23', '5.160.12.0/23', '5.160.14.0/24', '5.160.16.0/21', '5.160.24.0/22',
        '5.160.28.0/23', '5.160.31.0/24', '5.160.32.0/21', '5.160.40.0/22', '5.160.44.0/23', '5.160.48.0/22', '5.160.52.0/23', '5.160.54.0/24',
        '5.160.56.0/21', '5.160.64.0/19', '5.160.96.0/21', '5.160.104.0/22', '5.160.108.0/23', '5.160.112.0/20', '5.160.128.0/22', '5.160.133.0/24',
        '5.160.134.0/23', '5.160.136.0/21', '46.209.0.0/19', '46.209.40.0/21', '46.209.48.0/20', '46.209.64.0/18', '46.209.128.0/17', '77.104.64.0/20',
        '77.104.80.0/21', '77.104.88.0/22', '81.12.0.0/21', '87.107.16.0/22', '92.242.192.0/19', '95.38.96.0/21', '95.38.104.0/22',
    ]},
    {'name': 'Afranet', 'ranges': [
        '31.14.112.0/20', '31.47.32.0/19', '46.38.144.0/24', '46.102.128.0/20', '78.109.192.0/20', '79.175.128.0/18', '80.75.0.0/20', '81.90.144.0/20',
        '86.104.32.0/20', '93.113.224.0/20', '185.3.125.0/24', '185.3.126.0/23', '217.11.16.0/20',
    ]},
    {'name': 'Tose\'h Fanavari Ertebabat Pasargad Arian Co. PJS', 'ranges': [
        '5.200.64.0/19', '31.24.200.0/21', '31.25.104.0/21', '31.217.208.0/21', '37.19.80.0/20', '37.32.36.0/22', '37.114.192.0/18', '37.191.75.0/24',
        '37.191.76.0/22', '37.191.80.0/21', '37.191.88.0/22', '37.191.92.0/22', '37.221.0.0/18', '37.235.16.0/20', '45.128.140.0/22', '45.140.228.0/22',
        '45.144.124.0/22', '45.156.180.0/22', '45.156.192.0/22', '46.32.0.0/22', '46.32.4.0/24', '46.32.5.0/24', '46.32.6.0/23', '46.32.9.0/24',
        '46.32.10.0/23', '46.32.12.0/23', '46.32.14.0/24', '46.32.15.0/24', '46.32.16.0/20', '46.34.164.0/22', '46.34.168.0/21', '78.111.8.0/21',
        '78.154.32.0/19', '78.158.160.0/22', '79.132.200.0/22', '80.71.112.0/24', '80.253.128.0/20', '81.29.240.0/23', '81.91.144.0/20', '85.198.48.0/20',
        '109.201.0.0/19', '109.230.64.0/21', '176.221.64.0/24', '178.248.40.0/21', '185.4.16.0/22', '185.12.60.0/23', '185.21.68.0/22', '185.21.76.0/22',
        '185.30.76.0/22', '185.40.240.0/22', '185.45.188.0/22', '185.70.60.0/22', '188.75.64.0/22', '188.121.128.0/19', '188.136.130.0/24', '213.176.20.0/22',
        '213.195.0.0/20', '213.207.192.0/20', '217.66.192.0/22', '217.146.208.0/20',
    ]},
    {'name': 'AbrArvan CDN and IaaS', 'ranges': [
        '5.253.24.0/22', '37.32.0.0/23', '37.32.2.0/24', '37.32.4.0/22', '37.32.8.0/21', '37.32.16.0/20', '37.152.176.0/20', '45.82.136.0/22',
        '94.101.176.0/20', '128.0.105.0/24', '185.74.165.0/24', '185.97.116.0/22', '185.206.92.0/22', '185.220.224.0/23', '185.220.227.0/24', '185.226.116.0/22',
        '185.228.236.0/23', '185.228.238.0/24', '185.231.180.0/22', '185.239.104.0/22', '188.121.96.0/19', '188.213.196.0/22',
    ]},
    {'name': 'Parsan Lin Co. PJS', 'ranges': [
        '31.214.146.0/23', '31.214.168.0/21', '31.214.228.0/22', '31.214.248.0/22', '31.214.255.0/24', '37.10.64.0/23', '37.10.66.0/23', '37.10.109.0/24',
        '37.228.136.0/22', '46.41.192.0/18', '46.167.128.0/19', '77.77.64.0/18', '82.99.192.0/19', '82.99.225.0/24', '82.99.226.0/23', '82.99.228.0/22',
        '82.99.232.0/21', '82.99.240.0/20', '95.156.236.0/23', '95.156.252.0/22', '109.230.200.0/24', '134.255.200.0/22', '185.10.71.0/24', '185.13.228.0/22',
        '185.192.112.0/23', '185.192.114.0/24',
    ]},
    {'name': 'Farahoosh Dena PLC', 'ranges': [
        '31.170.48.0/22', '31.170.52.0/23', '31.170.54.0/24', '31.170.56.0/21', '37.49.148.0/24', '94.74.128.0/21', '94.74.136.0/24', '94.74.138.0/23',
        '94.74.141.0/24', '94.74.142.0/23', '94.74.144.0/24', '94.74.146.0/24', '94.74.148.0/22', '94.74.160.0/22', '94.74.165.0/24', '94.74.166.0/23',
        '94.74.168.0/23', '94.74.170.0/24', '94.74.172.0/24', '94.74.174.0/23', '94.74.176.0/21', '94.74.186.0/24', '94.74.188.0/22', '176.46.134.0/24',
        '176.46.138.0/23', '176.46.141.0/24', '176.46.152.0/24', '176.46.155.0/24', '176.46.157.0/24', '176.46.158.0/24',
    ]},
    {'name': 'GOSTARESH-E-ERTEBATAT-E MABNA COMPANY', 'ranges': [
        '31.184.128.0/23', '31.184.132.0/22', '31.184.136.0/21', '31.184.144.0/24', '31.184.146.0/23', '31.184.148.0/22', '31.184.152.0/21', '31.184.160.0/22',
        '31.184.165.0/24', '31.184.168.0/22', '31.184.173.0/24', '31.184.174.0/24', '31.184.176.0/20', '37.130.200.0/22', '91.241.20.0/23', '178.252.128.0/20',
        '178.252.144.0/22', '178.252.148.0/23', '178.252.151.0/24', '178.252.152.0/21', '178.252.160.0/19', '185.115.148.0/22',
    ]},
    {'name': 'Khalij Fars Ettela Resan LTD', 'ranges': [
        '5.23.112.0/21', '95.130.56.0/21', '109.72.192.0/20', '109.238.176.0/20', '164.138.204.0/24', '176.67.64.0/20', '185.11.176.0/22', '185.193.208.0/22',
        '185.214.36.0/22', '185.226.132.0/22', '185.246.4.0/22',
    ]},
    {'name': 'Faraso Samaneh Pasargad Ltd.', 'ranges': [
        '5.63.8.0/22', '5.63.12.0/23', '5.63.14.0/24', '14.102.14.0/24', '45.89.236.0/22', '45.135.240.0/24', '45.135.243.0/24', '61.14.229.0/24',
        '158.58.184.0/21', '185.2.12.0/22', '185.179.90.0/24', '194.62.17.0/24', '195.226.223.0/24', '212.18.108.0/24',
    ]},
    {'name': 'Sefroyek Pardaz Engineering PJSC', 'ranges': [
        '5.1.43.0/24', '37.32.32.0/22', '37.75.243.0/24', '37.75.244.0/22', '45.9.252.0/23', '45.9.254.0/24', '45.87.4.0/23', '45.140.224.0/22',
        '46.28.72.0/22', '46.28.76.0/23', '46.28.79.0/24', '78.110.120.0/22', '80.71.149.0/24', '80.249.112.0/23', '80.249.114.0/24', '84.47.224.0/21',
        '85.133.140.0/24', '85.133.239.0/24', '85.198.24.0/22', '88.135.36.0/22', '91.236.168.0/23', '91.247.171.0/24', '152.89.44.0/22', '158.255.78.0/24',
        '185.18.212.0/22', '185.36.228.0/24', '185.51.200.0/22', '185.58.240.0/22', '185.112.149.0/24', '185.112.150.0/23', '185.121.128.0/22', '185.128.136.0/22',
        '185.141.104.0/22', '185.141.132.0/22', '185.170.8.0/24', '185.171.54.0/23', '185.173.129.0/24', '185.173.130.0/24', '185.182.248.0/22', '185.206.231.0/24',
        '185.213.195.0/24', '185.233.131.0/24', '185.234.14.0/24', '185.235.245.0/24', '185.252.200.0/24', '188.209.152.0/23', '195.110.38.0/23', '195.211.44.0/22',
        '212.16.71.0/24', '212.80.31.0/24', '217.172.120.0/21',
    ]},
    {'name': 'Fanava Group', 'ranges': [
        '78.157.33.0/24', '89.221.84.0/22', '89.221.95.0/24', '95.38.0.0/21', '95.38.10.0/23', '95.38.13.0/24', '95.38.15.0/24', '95.38.16.0/21',
        '95.38.24.0/22', '95.38.29.0/24', '95.38.30.0/24', '95.38.32.0/22', '95.38.39.0/24', '95.38.40.0/24', '95.38.42.0/24', '95.38.44.0/24',
        '95.38.46.0/23', '95.38.48.0/21', '95.38.56.0/23', '95.38.59.0/24', '95.38.60.0/22', '95.38.64.0/22', '95.38.68.0/24', '95.38.73.0/24',
        '95.38.75.0/24', '95.38.76.0/23', '95.38.78.0/24', '95.38.81.0/24', '95.38.82.0/23', '95.38.84.0/22', '95.38.88.0/22', '95.38.94.0/23',
        '95.38.110.0/23', '95.38.112.0/21', '95.38.122.0/23', '95.38.124.0/22', '95.38.160.0/21', '95.38.176.0/20', '95.38.192.0/23', '95.38.196.0/24',
        '95.38.199.0/24', '95.38.220.0/22', '95.38.224.0/24', '95.38.226.0/23', '95.38.228.0/22', '95.38.232.0/21', '95.38.252.0/23', '95.38.255.0/24',
        '185.20.161.0/24', '185.20.162.0/23',
    ]},
    {'name': 'Hamara System Tabriz Engineering Company', 'ranges': [
        '46.245.0.0/18', '212.120.192.0/19',
    ]},
    {'name': 'University of Tehran', 'ranges': [
        '80.66.176.0/20', '185.197.112.0/22', '188.118.64.0/18',
    ]},
    {'name': 'Datak Company LLC', 'ranges': [
        '81.91.128.0/20', '91.184.80.0/20', '109.162.128.0/18', '109.162.192.0/19', '109.162.224.0/20', '213.207.208.0/20', '213.207.240.0/20',
    ]},
    {'name': 'Sepanta Communication Development Co. Ltd', 'ranges': [
        '85.133.128.0/21', '85.133.136.0/22', '85.133.141.0/24', '85.133.142.0/24', '85.133.144.0/22', '85.133.148.0/23', '85.133.150.0/24', '85.133.152.0/24',
        '85.133.154.0/23', '85.133.156.0/22', '85.133.164.0/23', '85.133.167.0/24', '85.133.168.0/24', '85.133.171.0/24', '85.133.172.0/23', '85.133.175.0/24',
        '85.133.176.0/20', '85.133.192.0/24', '85.133.209.0/24', '85.133.210.0/23', '85.133.212.0/23', '85.133.222.0/23', '85.133.226.0/24', '85.133.231.0/24',
        '85.133.232.0/24', '85.133.235.0/24', '85.133.244.0/24', '85.133.251.0/24', '85.133.255.0/24',
    ]},
    {'name': 'Institute for Research in Fundamental Sciences', 'ranges': [
        '46.38.129.0/24', '46.38.131.0/24', '79.127.65.0/24', '81.12.12.0/24', '87.107.116.0/23', '94.184.64.0/20', '94.184.80.0/22', '94.184.94.0/23',
        '94.184.120.0/21', '94.184.136.0/22', '94.184.160.0/20', '94.184.184.0/21', '94.184.192.0/18', '185.62.232.0/22', '193.104.212.0/24', '193.189.122.0/24',
        '193.189.123.0/24', '194.225.0.0/20', '194.225.16.0/21', '194.225.64.0/22', '194.225.68.0/23', '194.225.70.0/24', '194.225.71.0/24', '194.225.72.0/22',
        '194.225.76.0/24', '194.225.88.0/21', '194.225.96.0/22', '194.225.100.0/24', '194.225.102.0/23', '194.225.104.0/21', '194.225.112.0/20', '194.225.128.0/23',
        '194.225.130.0/23', '194.225.132.0/22', '194.225.136.0/21', '194.225.144.0/22', '194.225.150.0/23', '194.225.152.0/21', '194.225.160.0/22', '194.225.164.0/23',
        '194.225.174.0/23', '194.225.176.0/21', '194.225.240.0/20', '212.16.64.0/22', '212.16.75.0/24', '212.16.82.0/23', '212.16.88.0/24', '212.16.91.0/24',
        '212.80.3.0/24', '212.80.5.0/24', '212.80.13.0/24', '212.80.15.0/24', '212.80.16.0/24', '212.80.30.0/24',
    ]},
    {'name': 'Sharif University Of Technology', 'ranges': [
        '2.189.80.0/22', '81.31.160.0/19', '94.184.128.0/21', '152.89.12.0/22', '194.225.32.0/20', '194.225.80.0/21', '213.233.160.0/19',
    ]},
    {'name': 'ANDISHE SABZ KHAZAR CO. P.J.S.', 'ranges': [
        '89.144.128.0/18', '95.81.78.0/24', '109.109.32.0/19', '159.20.96.0/20', '185.56.96.0/22',
    ]},
    {'name': 'Bozorg Net-e Aria', 'ranges': [
        '95.80.128.0/18', '185.57.132.0/22',
    ]},
    {'name': 'IRIB (Islamic Republic of Iran Broadcasting)', 'ranges': [
        '5.160.188.0/24', '77.36.128.0/17', '91.225.52.0/24', '185.194.244.0/22',
    ]},
    {'name': 'Green Web Samaneh Novin PJSC', 'ranges': [
        '5.182.44.0/23', '5.182.46.0/24', '45.159.112.0/22', '62.3.42.0/24', '85.208.253.0/24', '85.208.254.0/23', '91.247.174.0/24', '185.4.28.0/22',
        '185.50.37.0/24', '185.50.38.0/23', '185.116.160.0/22', '185.213.164.0/25', '185.213.165.0/24', '185.213.167.0/24', '185.255.88.0/23', '185.255.90.0/24',
        '193.141.64.0/23', '193.141.126.0/24',
    ]},
    {'name': 'Vandad Vira Hooman LLC', 'ranges': [
        '45.139.10.0/23', '45.149.76.0/22', '45.159.149.0/24', '45.159.150.0/24', '62.3.41.0/24', '62.106.95.0/24', '91.212.174.0/24', '91.234.39.0/24',
        '130.185.72.0/21', '146.19.212.0/24', '171.22.24.0/22', '176.120.16.0/24', '178.239.151.0/24', '178.239.158.0/24', '185.7.212.0/24', '185.8.172.0/22',
        '185.19.201.0/24', '185.105.239.0/24', '185.164.72.0/23', '185.208.174.0/23', '185.231.112.0/24', '185.231.115.0/24', '185.243.48.0/24', '185.252.86.0/24',
        '193.5.44.0/24', '194.48.198.0/24', '194.147.142.0/24', '194.180.11.0/24', '217.114.40.0/24',
    ]},
    {'name': 'Pejvak Ertebatat Atiyeh Roshan Company (P.J.S.)', 'ranges': [
        '94.182.4.0/22', '185.11.68.0/22', '185.59.112.0/23', '185.83.196.0/22',
    ]},
    {'name': 'Noavaran Fan Avazeh (Digikala)', 'ranges': [
        '185.188.104.0/23', '185.188.107.0/24',
    ]},
    {'name': 'Homaye Jahan Nama Co.', 'ranges': [
        '185.176.56.0/22', '212.86.64.0/19',
    ]},
    {'name': 'Shiraz University', 'ranges': [
        '46.209.32.0/21', '87.107.56.0/21', '87.107.176.0/21', '151.232.112.0/22', '178.173.152.0/21', '185.64.176.0/22',
    ]},
]

def dns_encode_name(name):
    out = b""
    for part in name.rstrip('.').split('.'):
        if not part:
            continue
        b = part.encode('idna') if any(ord(c) > 127 for c in part) else part.encode('ascii')
        out += bytes([len(b)]) + b
    return out + b"\x00"


def dns_build_query(domain, qtype=1):
    qid = random.randint(0, 65535)
    header = struct.pack('>HHHHHH', qid, 0x0100, 1, 0, 0, 0)
    question = dns_encode_name(domain) + struct.pack('>HH', qtype, 1)
    return header + question


def dns_read_name(buf, offset):
    labels = []
    jumped = False
    original_next = offset
    safety = 0
    while True:
        safety += 1
        if safety > 128:
            raise ValueError("DNS name parse: pointer loop")
        length = buf[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xc0) == 0xc0:
            pointer = ((length & 0x3f) << 8) | buf[offset + 1]
            if not jumped:
                original_next = offset + 2
            offset = pointer
            jumped = True
            continue
        offset += 1
        labels.append(buf[offset:offset + length].decode('ascii', errors='replace'))
        offset += length
    return '.'.join(labels), (original_next if jumped else offset)


def dns_parse_response(buf):
    _qid, flags, qdcount, ancount, _ns, _ar = struct.unpack('>HHHHHH', buf[:12])
    rcode = flags & 0x0f
    truncated = bool(flags & 0x0200)
    offset = 12
    for _ in range(qdcount):
        _, offset = dns_read_name(buf, offset)
        offset += 4
    ips = []
    for _ in range(ancount):
        _, offset = dns_read_name(buf, offset)
        rtype, _rclass, _ttl, rdlength = struct.unpack('>HHIH', buf[offset:offset + 10])
        offset += 10
        if rtype == 1 and rdlength == 4:
            ips.append(socket.inet_ntoa(buf[offset:offset + 4]))
        offset += rdlength
    return rcode, ips, truncated


def _recv_exact(sock, n):
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf if len(buf) == n else None


def _dns_over_tcp(host, port, query, timeout):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((host, port))
        framed = struct.pack('>H', len(query)) + query
        s.sendall(framed)
        length_buf = _recv_exact(s, 2)
        if not length_buf:
            return None, None
        mlen = struct.unpack('>H', length_buf)[0]
        data = _recv_exact(s, mlen)
        s.close()
        if not data:
            return None, None
        rcode, ips, _trunc = dns_parse_response(data)
        return ips, rcode
    except Exception:
        return None, None
    finally:
        try:
            s.close()
        except Exception:
            pass


def resolve_dns(server_host, server_port, domain, timeout=3.0):
    """Query a DNS server directly (no DoH, no third party). Real UDP query,
    with a TCP retry if the answer is truncated or UDP is filtered."""
    t0 = time.time()
    query = dns_build_query(domain)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(query, (server_host, server_port))
        data, _addr = s.recvfrom(4096)
        s.close()
        rcode, ips, truncated = dns_parse_response(data)
        elapsed = (time.time() - t0) * 1000
        if truncated:
            tips, trcode = _dns_over_tcp(server_host, server_port, query, timeout)
            if tips:
                return {'success': True, 'ips': tips, 'time_ms': elapsed, 'rcode': trcode, 'method': 'tcp (truncated udp reply)'}
        if not ips:
            return {'success': False, 'ips': [], 'time_ms': elapsed, 'rcode': rcode,
                     'error': f'no A record (rcode {rcode})', 'method': 'udp'}
        return {'success': True, 'ips': ips, 'time_ms': elapsed, 'rcode': rcode, 'method': 'udp'}
    except socket.timeout:
        tips, trcode = _dns_over_tcp(server_host, server_port, query, timeout)
        elapsed = (time.time() - t0) * 1000
        if tips:
            return {'success': True, 'ips': tips, 'time_ms': elapsed, 'rcode': trcode, 'method': 'tcp (udp timed out)'}
        return {'success': False, 'ips': [], 'time_ms': elapsed, 'error': 'timeout (udp & tcp)', 'method': 'udp+tcp'}
    except Exception as e:
        return {'success': False, 'ips': [], 'time_ms': (time.time() - t0) * 1000, 'error': str(e), 'method': 'udp'}


def _ping_cmd(ip, count, timeout_s):
    system = platform.system()
    if system == 'Windows':
        return ['ping', '-n', str(count), '-w', str(int(timeout_s * 1000)), ip]
    elif system == 'Darwin':
        return ['ping', '-c', str(count), '-t', str(int(timeout_s * count) + 3), ip]
    else:
        return ['ping', '-c', str(count), '-W', str(max(1, int(timeout_s))),
                 '-w', str(int(timeout_s * count) + 3), ip]


def _parse_ping(output):
    system = platform.system()
    result = {'loss': 1.0, 'avg_ms': None, 'min_ms': None, 'max_ms': None}
    if system == 'Windows':
        loss_m = re.search(r'\((\d+)% loss\)', output)
        if loss_m:
            result['loss'] = int(loss_m.group(1)) / 100.0
        avg_m = re.search(r'Average = (\d+)ms', output)
        min_m = re.search(r'Minimum = (\d+)ms', output)
        max_m = re.search(r'Maximum = (\d+)ms', output)
        if avg_m: result['avg_ms'] = float(avg_m.group(1))
        if min_m: result['min_ms'] = float(min_m.group(1))
        if max_m: result['max_ms'] = float(max_m.group(1))
    else:
        loss_m = re.search(r'([\d.]+)% packet loss', output)
        if loss_m:
            result['loss'] = float(loss_m.group(1)) / 100.0
        rtt_m = re.search(r'= ([\d.]+)/([\d.]+)/([\d.]+)', output)
        if rtt_m:
            result['min_ms'] = float(rtt_m.group(1))
            result['avg_ms'] = float(rtt_m.group(2))
            result['max_ms'] = float(rtt_m.group(3))
    return result


_PING_AVAILABLE = shutil.which('ping') is not None


def measure_ping(ip, count=4, timeout_s=1.5):
    if not _PING_AVAILABLE:
        return {'available': False, 'loss': None, 'avg_ms': None, 'min_ms': None, 'max_ms': None}
    cmd = _ping_cmd(ip, count, timeout_s)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=count * timeout_s + 8)
        parsed = _parse_ping(proc.stdout)
        parsed['available'] = True
        return parsed
    except subprocess.TimeoutExpired:
        return {'available': True, 'loss': 1.0, 'avg_ms': None, 'min_ms': None, 'max_ms': None, 'error': 'ping timed out'}
    except Exception as e:
        return {'available': True, 'loss': 1.0, 'avg_ms': None, 'min_ms': None, 'max_ms': None, 'error': str(e)}


def check_tls(ip, domain, port=443, timeout=5.0):
    t0 = time.time()
    try:
        raw = socket.create_connection((ip, port), timeout=timeout)
    except Exception as e:
        return {'tcp_connect': False, 'error': f'{type(e).__name__}: {e}'}
    tcp_ms = (time.time() - t0) * 1000

    ctx = ssl.create_default_context()
    t1 = time.time()
    try:
        ssock = ctx.wrap_socket(raw, server_hostname=domain)
        tls_ms = (time.time() - t1) * 1000
    except Exception as e:
        try:
            raw.close()
        except Exception:
            pass
        return {'tcp_connect': True, 'tcp_ms': round(tcp_ms, 1), 'tls_handshake': False,
                'cert_valid': False, 'error': str(e)}

    try:
        req = (f"GET / HTTP/1.1\r\nHost: {domain}\r\nUser-Agent: SignalCheck/1.0\r\n"
               f"Accept: */*\r\nConnection: close\r\n\r\n")
        ssock.settimeout(timeout)
        t2 = time.time()
        ssock.sendall(req.encode())
        chunk = ssock.recv(4096)
        ttfb_ms = (time.time() - t2) * 1000
        status_m = re.search(rb'HTTP/\d\.\d (\d+)', chunk)
        status = int(status_m.group(1)) if status_m else None
        ssock.close()
        return {
            'tcp_connect': True, 'tcp_ms': round(tcp_ms, 1),
            'tls_handshake': True, 'tls_ms': round(tls_ms, 1), 'cert_valid': True,
            'ttfb_ms': round(ttfb_ms, 1), 'status': status,
        }
    except Exception as e:
        try:
            ssock.close()
        except Exception:
            pass
        return {'tcp_connect': True, 'tcp_ms': round(tcp_ms, 1), 'tls_handshake': True,
                'cert_valid': True, 'error': f'http error: {e}'}


def score_result(r):
    if not r['resolved']:
        return 0, 'unresolved'
    ping = r['ping']
    tls = r['tls']

    resolve_pts = 20
    loss = ping.get('loss')
    loss = 1.0 if loss is None else loss
    ping_pts = (1 - loss) * 25

    avg_ms = ping.get('avg_ms')
    latency_pts = 0 if avg_ms is None else max(0, 15 - avg_ms / 40)

    content_pts = 0
    if tls.get('tcp_connect'):
        if tls.get('cert_valid') and tls.get('status') is not None and 200 <= tls['status'] < 400:
            content_pts = 40
        elif tls.get('cert_valid'):
            content_pts = 25
        else:
            content_pts = 10

    score = round(max(0, min(100, resolve_pts + ping_pts + latency_pts + content_pts)))

    if loss >= 1.0 and not tls.get('tcp_connect'):
        verdict = 'blocked'
    elif score >= 75:
        verdict = 'excellent'
    elif score >= 50:
        verdict = 'good'
    elif score >= 25:
        verdict = 'poor'
    else:
        verdict = 'blocked'
    return score, verdict


def parse_server_entry(raw):
    raw = raw.strip()
    port = 53
    host = raw
    m = re.match(r'^\[([0-9a-fA-F:]+)\](?::(\d+))?$', raw)
    if m:
        host = m.group(1)
        if m.group(2):
            port = int(m.group(2))
    else:
        parts = raw.rsplit(':', 1)
        if len(parts) == 2 and parts[1].isdigit() and parts[0].count(':') == 0:
            host, port = parts[0], int(parts[1])

    try:
        socket.inet_aton(host)
        is_ip = True
    except OSError:
        is_ip = False

    resolved_host = host
    if not is_ip:
        try:
            resolved_host = socket.gethostbyname(host)
        except Exception:
            resolved_host = None

    return {'label': raw, 'host': resolved_host, 'port': port}


def run_single_test(server, domain, rounds, timeout):
    if not server['host']:
        return {
            'server': server['label'], 'domain': domain, 'resolved': False,
            'ip': None, 'resolve_ms': None, 'error': 'could not look up DNS server hostname',
            'ping': {}, 'tls': {}, 'score': 0, 'verdict': 'unresolved',
        }

    dns_res = resolve_dns(server['host'], server['port'], domain, timeout=timeout)
    if not dns_res['success']:
        result = {
            'server': server['label'], 'domain': domain, 'resolved': False,
            'ip': None, 'resolve_ms': dns_res.get('time_ms'), 'error': dns_res.get('error'),
            'ping': {}, 'tls': {}, 'dns_method': dns_res.get('method'),
        }
        result['score'], result['verdict'] = score_result(result)
        return result

    ip = dns_res['ips'][0]
    ping = measure_ping(ip, count=rounds, timeout_s=min(2.0, timeout / 2))
    tls = check_tls(ip, domain, timeout=timeout)

    result = {
        'server': server['label'], 'domain': domain, 'resolved': True,
        'ip': ip, 'all_ips': dns_res['ips'], 'resolve_ms': round(dns_res['time_ms'], 1),
        'dns_method': dns_res.get('method'),
        'ping': ping, 'tls': tls,
    }
    result['score'], result['verdict'] = score_result(result)
    return result


JOBS = {}
JOBS_LOCK = threading.Lock()


def start_job(servers_raw, domains, rounds, timeout, concurrency, stages=1, stage_interval=5.0):
    job_id = uuid.uuid4().hex
    q = queue.Queue()
    servers = [parse_server_entry(s) for s in servers_raw if s.strip()]
    tasks = [(srv, dom) for srv in servers for dom in domains]
    total = len(tasks) * max(1, stages)
    pause_event = threading.Event()
    pause_event.set()
    with JOBS_LOCK:
        JOBS[job_id] = {'queue': q, 'total': total, 'pause_event': pause_event}

    def wait_if_paused():
        while not pause_event.is_set():
            time.sleep(0.15)

    def run_stage(stage, stages_total, done_ref, done_lock):
        task_queue = queue.Queue()
        for t in tasks:
            task_queue.put(t)

        def worker():
            while True:
                wait_if_paused()
                try:
                    srv, dom = task_queue.get_nowait()
                except queue.Empty:
                    return
                try:
                    res = run_single_test(srv, dom, rounds, timeout)
                except Exception as e:
                    res = {'server': srv.get('label', '?'), 'domain': dom, 'resolved': False,
                           'error': str(e), 'score': 0, 'verdict': 'unresolved', 'ping': {}, 'tls': {}}
                res['stage'] = stage
                res['stages_total'] = stages_total
                with done_lock:
                    done_ref[0] += 1
                    done_n = done_ref[0]
                q.put({'type': 'result', 'data': res, 'done': done_n, 'total': total})

        threads = [threading.Thread(target=worker, daemon=True) for _ in range(max(1, concurrency))]
        for th in threads:
            th.start()
        for th in threads:
            th.join()

    def worker_main():
        q.put({'type': 'meta', 'total': total, 'stages': stages})
        done_ref = [0]
        done_lock = threading.Lock()
        for stage in range(1, max(1, stages) + 1):
            q.put({'type': 'stage_start', 'stage': stage, 'stages': stages})
            run_stage(stage, stages, done_ref, done_lock)
            if stage < stages:
                waited = 0.0
                while waited < stage_interval:
                    wait_if_paused()
                    time.sleep(0.15)
                    waited += 0.15
        q.put({'type': 'done'})

    threading.Thread(target=worker_main, daemon=True).start()
    return job_id


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, fmt, *args):
        pass

    def _send_json(self, obj, status=200):
        body = json.dumps(obj).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == '/' or self.path == '/index.html':
            body = INDEX_HTML.encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == '/api/ranges':
            self._send_json({'providers': DNS_RANGE_PROVIDERS})
            return

        if self.path.startswith('/api/stream/'):
            job_id = self.path.rsplit('/', 1)[-1]
            with JOBS_LOCK:
                job = JOBS.get(job_id)
            if not job:
                self._send_json({'error': 'unknown job'}, 404)
                return
            self.send_response(200)
            self.send_header('Content-Type', 'text/event-stream')
            self.send_header('Cache-Control', 'no-cache')
            self.send_header('Connection', 'keep-alive')
            self.end_headers()
            q = job['queue']
            try:
                while True:
                    try:
                        item = q.get(timeout=30)
                    except queue.Empty:
                        self.wfile.write(b': keepalive\n\n')
                        self.wfile.flush()
                        continue
                    payload = f"data: {json.dumps(item)}\n\n".encode('utf-8')
                    self.wfile.write(payload)
                    self.wfile.flush()
                    if item.get('type') == 'done':
                        break
            except (BrokenPipeError, ConnectionResetError):
                pass
            return

        if self.path == '/favicon.ico':
            self.send_response(204)
            self.end_headers()
            return

        self._send_json({'error': 'not found'}, 404)

    def do_POST(self):
        if self.path == '/api/start':
            length = int(self.headers.get('Content-Length', 0))
            raw = self.rfile.read(length)
            try:
                payload = json.loads(raw)
                servers = payload['servers']
                domains = payload['domains']
                rounds = max(1, min(10, int(payload.get('rounds', 4))))
                timeout = max(0.5, min(15, float(payload.get('timeout', 3))))
                concurrency = max(1, min(32, int(payload.get('concurrency', 6))))
                stages = max(1, min(20, int(payload.get('stages', 1))))
                stage_interval = max(0.0, min(300, float(payload.get('stage_interval', 5))))
            except Exception as e:
                self._send_json({'error': f'bad request: {e}'}, 400)
                return
            job_id = start_job(servers, domains, rounds, timeout, concurrency, stages, stage_interval)
            self._send_json({'job_id': job_id})
            return

        if self.path.startswith('/api/pause/'):
            job_id = self.path.rsplit('/', 1)[-1]
            with JOBS_LOCK:
                job = JOBS.get(job_id)
            if job:
                job['pause_event'].clear()
            self._send_json({'paused': True})
            return

        if self.path.startswith('/api/resume/'):
            job_id = self.path.rsplit('/', 1)[-1]
            with JOBS_LOCK:
                job = JOBS.get(job_id)
            if job:
                job['pause_event'].set()
            self._send_json({'paused': False})
            return

        self._send_json({'error': 'not found'}, 404)

INDEX_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Signal Check — local DNS reachability tester</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600;700&family=IBM+Plex+Sans:wght@400;500;600;700&family=Vazirmatn:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
  :root{
    --bg:#0a0f14; --panel:#10171e; --panel-2:#141d25; --line:#22313b; --line-soft:#1a252d;
    --text:#dfe7ea; --text-dim:#8ca0aa; --text-faint:#56656d;
    --signal:#4be3a0; --signal-dim:#235a45; --amber:#f2b03d; --bad:#ef5b5b; --bad-dim:#5a2626;
    --ip:#6fd0ff; --ip-bg:rgba(111,208,255,0.09); --ip-border:rgba(111,208,255,0.28);
    --server:#c298ff; --server-bg:rgba(194,152,255,0.09); --server-border:rgba(194,152,255,0.28);
    --mono:'IBM Plex Mono', ui-monospace, monospace; --sans:'IBM Plex Sans', system-ui, sans-serif;
  }
  html[dir="rtl"]{ --sans:'Vazirmatn', system-ui, sans-serif; --mono:'Vazirmatn', ui-monospace, monospace; }
  html[dir="rtl"] .server-chip, html[dir="rtl"] .ip-chip, html[dir="rtl"] code,
  html[dir="rtl"] .rank, html[dir="rtl"] input, html[dir="rtl"] textarea { direction:ltr; unicode-bidi:isolate; }
  *{box-sizing:border-box;}
  html, body{height:100%;}
  body{margin:0; background:var(--bg); color:var(--text); font-family:var(--sans); line-height:1.45; position:relative;}
  #bgCanvas{position:fixed; inset:0; width:100%; height:100%; z-index:0; pointer-events:none; display:block;}
  .wrap{max-width:1180px; margin:0 auto; padding:40px 24px 80px; position:relative; z-index:1;}
  .hero{display:flex; flex-direction:column; gap:14px; border-bottom:1px solid var(--line-soft); padding-bottom:28px; margin-bottom:32px;}
  .hero-eyebrow{font-family:var(--mono); font-size:12px; letter-spacing:.14em; text-transform:uppercase; color:var(--signal); display:flex; align-items:center; gap:8px;}
  .dot{width:7px;height:7px;border-radius:50%;background:var(--signal); box-shadow:0 0 10px var(--signal); animation:pulse 2.2s infinite;}
  @keyframes pulse{0%,100%{opacity:1} 50%{opacity:.35}}
  .hero h1{font-family:var(--mono); font-size:clamp(28px,4vw,42px); font-weight:600; margin:0; letter-spacing:-0.01em;}
  .hero p{color:var(--text-dim); max-width:700px; margin:0; font-size:15px;}
  .hero-note{font-size:12.5px; color:var(--text-faint); border-left:2px solid var(--signal-dim); padding-left:10px; max-width:700px;}
  .grid{display:grid; grid-template-columns:1.1fr .9fr; gap:20px; margin-bottom:24px;}
  @media (max-width:860px){ .grid{grid-template-columns:1fr;} }
  .panel{background:linear-gradient(180deg, var(--panel), var(--panel-2)); border:1px solid var(--line); border-radius:10px; padding:20px 22px;
    box-shadow:0 12px 32px -18px rgba(0,0,0,0.6);}
  .panel h2{font-family:var(--mono); font-size:12px; text-transform:uppercase; letter-spacing:.1em; color:var(--text-dim); margin:0 0 4px;}
  .panel .sub{font-size:12.5px; color:var(--text-faint); margin:0 0 14px;}
  label.field{display:block; margin-bottom:14px;}
  label.field span.lbl{display:block; font-size:12.5px; color:var(--text-dim); margin-bottom:6px; font-family:var(--mono);}
  textarea, input[type=text], input[type=number]{width:100%; background:#0c1319; border:1px solid var(--line); border-radius:6px;
    color:var(--text); font-family:var(--mono); font-size:13px; padding:10px 12px; resize:vertical;}
  textarea:focus, input:focus{outline:none; border-color:var(--signal-dim); box-shadow:0 0 0 3px #4be3a01a;}
  textarea{min-height:120px;}
  .row2{display:grid; grid-template-columns:1fr 1fr; gap:12px;}
  .hint{font-size:11.5px; color:var(--text-faint); margin-top:5px;}
  .advanced summary{cursor:pointer; font-size:12.5px; color:var(--text-dim); font-family:var(--mono); margin:6px 0 12px;}
  .advanced[open] summary{margin-bottom:14px;}
  .provider-toolbar{display:flex; gap:8px; margin-bottom:10px;}
  .provider-toolbar input[type=text]{flex:1;}
  .mini-btn{background:transparent; border:1px solid var(--line); color:var(--text-dim); font-family:var(--mono);
    font-size:11.5px; padding:0 12px; border-radius:6px; cursor:pointer; white-space:nowrap;}
  .mini-btn:hover{border-color:var(--signal-dim); color:var(--signal);}
  .scan-order-btn{margin-top:12px; padding:9px 16px; font-size:12px;}
  .provider-list{max-height:280px; overflow-y:auto; border:1px solid var(--line); border-radius:8px; background:#0c1319;}
  .provider-item{border-bottom:1px solid var(--line-soft);}
  .provider-item:last-child{border-bottom:none;}
  .provider-item-row{display:flex; align-items:center; gap:10px; padding:9px 12px; font-size:12.5px;}
  .provider-item-row:hover{background:#0e1620;}
  .provider-item-row input[type=checkbox]{width:auto; accent-color:var(--signal); cursor:pointer; flex-shrink:0;}
  .provider-item-row .p-name{flex:1; color:var(--text); font-family:var(--sans); overflow:hidden; text-overflow:ellipsis; white-space:nowrap;}
  .provider-item-row .p-count{color:var(--text-faint); font-family:var(--mono); font-size:11px; white-space:nowrap;}
  .expand-btn{background:transparent; border:none; color:var(--text-faint); cursor:pointer; font-size:10px; padding:4px 2px;}
  .expand-btn:hover{color:var(--signal);}
  .range-sublist{background:#080d11; padding:4px 0 4px 34px; max-height:180px; overflow-y:auto;}
  .range-item{display:flex; align-items:center; gap:8px; padding:5px 12px 5px 0; font-family:var(--mono); font-size:11.5px; color:var(--text-dim); cursor:pointer;}
  .range-item input[type=checkbox]{width:auto; accent-color:var(--signal); cursor:pointer;}
  .range-item:hover{color:var(--text);}
  .public-dns-row{cursor:pointer;}
  .dns-ip-mono{font-family:var(--mono); font-size:11.5px; color:var(--ip); white-space:nowrap;}
  .dns-tag{background:#123324; color:var(--signal); border:1px solid var(--signal-dim); border-radius:20px;
    font-family:var(--mono); font-size:10px; padding:3px 9px; white-space:nowrap;}
  .selected-ranges-box{margin-top:16px; border:1px solid var(--line); border-radius:8px; padding:12px; background:#0c1319;}
  .selected-range-item{
    display:flex; align-items:center; gap:8px; background:var(--panel); border:1px solid var(--line);
    border-radius:6px; padding:8px 10px; margin-bottom:6px; cursor:grab; font-size:12.5px; font-family:var(--sans);
  }
  .selected-range-item:last-child{margin-bottom:0;}
  .selected-range-item.dragging{opacity:.4;}
  .selected-range-item .drag-handle{color:var(--text-faint); font-size:13px;}
  .selected-range-item .sr-name{flex:1; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;}
  .selected-range-item .sr-count{color:var(--text-faint); font-family:var(--mono); font-size:11px; white-space:nowrap;}
  .mode-toggle{display:flex; gap:6px; background:#0c1319; border:1px solid var(--line); border-radius:8px; padding:4px; margin-bottom:8px;}
  .mode-opt{flex:1; background:transparent; border:none; border-radius:6px; color:var(--text-dim); font-family:var(--mono);
    font-size:12.5px; font-weight:600; padding:9px 10px; cursor:pointer; transition:background .15s ease, color .15s ease;}
  .mode-opt:hover{color:var(--text);}
  .mode-opt.active{background:var(--signal); color:#062018;}
  .tests-estimate{font-family:var(--mono); font-size:11.5px; color:var(--text-dim); margin-bottom:10px; min-height:14px;}
  .tests-estimate b{color:var(--signal);}
  .run-row{display:flex; gap:10px; margin-top:6px;}
  .run-row .run{margin-top:0;}
  .pause-btn{background:transparent; border:1px solid var(--line); color:var(--text); font-family:var(--mono);
    font-weight:600; font-size:13px; border-radius:8px; padding:13px 18px; cursor:pointer; white-space:nowrap;}
  .pause-btn:hover{border-color:var(--amber); color:var(--amber);}
  .pause-btn.paused{border-color:var(--signal-dim); color:var(--signal);}
  button.run{width:100%; background:var(--signal); color:#062018; border:none; border-radius:8px; font-family:var(--mono);
    font-weight:600; font-size:14.5px; letter-spacing:.02em; padding:13px 18px; cursor:pointer; margin-top:6px;}
  button.run:hover{background:#63eeb0;}
  button.run:disabled{background:var(--signal-dim); color:var(--text-faint); cursor:not-allowed;}
  button.run{position:relative;}
  .spinner{display:inline-block; width:13px; height:13px; border-radius:50%; border:2px solid rgba(6,32,24,0.35);
    border-top-color:#062018; margin-right:8px; vertical-align:-2px; animation:spin .7s linear infinite;}
  @keyframes spin{to{transform:rotate(360deg);}}
  .progress-wrap{margin-top:14px; display:none;}
  .progress-wrap.show{display:block;}
  .progress-bar{height:5px; background:#0c1319; border-radius:3px; overflow:hidden; border:1px solid var(--line);}
  .progress-fill{height:100%; width:0%; background:linear-gradient(90deg,var(--signal-dim),var(--signal)); transition:width .2s ease;}
  .progress-label{font-family:var(--mono); font-size:11.5px; color:var(--text-faint); margin-top:6px;}
  .live-chart{width:100%; height:74px; display:block; margin-top:12px; border:1px solid var(--line); border-radius:8px; background:#0c1319;}
  .scan-status{margin-top:12px; border:1px solid var(--line); border-radius:8px; background:#0c1319; padding:12px 14px;}
  .scan-status-row{display:flex; justify-content:space-between; align-items:center; font-family:var(--mono); font-size:12px; color:var(--text-dim);}
  .scan-status-row + .scan-status-row{margin-top:8px;}
  .scan-status-row b{color:var(--text); font-weight:600;}
  .scan-status-bar{height:4px; background:#131c24; border-radius:3px; overflow:hidden; margin-top:6px;}
  .scan-status-bar-fill{height:100%; background:linear-gradient(90deg,var(--signal-dim),var(--signal));}
  .results-header{display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:14px;}
  .results-header h2{font-family:var(--mono); font-size:15px; margin:0;}
  .results-actions{display:flex; gap:8px; flex-wrap:wrap; align-items:center;}
  select.filter{background:#0c1319; border:1px solid var(--line); color:var(--text); font-family:var(--mono); font-size:12px; padding:8px 10px; border-radius:6px;}
  button.dl{background:transparent; border:1px solid var(--line); color:var(--text); font-family:var(--mono); font-size:12px; padding:8px 14px; border-radius:6px; cursor:pointer;}
  button.dl:hover{border-color:var(--signal-dim); color:var(--signal);}
  .table-wrap{overflow-x:auto; border:1px solid var(--line); border-radius:10px; box-shadow:0 16px 40px -22px rgba(0,0,0,0.7);}
  .summary-bar{display:flex; gap:10px; flex-wrap:wrap; margin-bottom:14px; font-family:var(--mono); font-size:12px; color:var(--text-dim);}
  .summary-chip{display:inline-flex; align-items:center; gap:6px; padding:5px 12px; border-radius:20px; background:#0c1319; border:1px solid var(--line);}
  .summary-chip.muted-chip{color:var(--text-faint); font-style:italic;}
  .summary-chip .dot2{width:7px; height:7px; border-radius:50%;}
  table{width:100%; border-collapse:collapse; font-size:12.5px; table-layout:fixed;}
  .ltr-table{direction:ltr;}
  @media (max-width:720px){
    #resultsTable{table-layout:auto; min-width:820px;}
    #resultsTable td, #resultsTable th{white-space:nowrap; max-width:none; overflow:visible; text-overflow:clip;}
  }
  thead th{text-align:left; font-family:var(--mono); font-size:10.5px; text-transform:uppercase; letter-spacing:.05em; color:var(--text-faint);
    padding:10px 10px; border-bottom:1px solid var(--line); background:#0c1319; position:sticky; top:0; cursor:pointer;
    white-space:nowrap; overflow:hidden; text-overflow:ellipsis;}
  thead th:hover{color:var(--signal);}
  tbody td{padding:9px 10px; border-bottom:1px solid var(--line-soft); font-family:var(--mono); font-size:12px; vertical-align:middle;
    white-space:nowrap; overflow:hidden; text-overflow:ellipsis; max-width:0;}
  tbody tr{border-left:3px solid transparent; transition:background .12s ease;}
  tbody tr:hover{background:#0e1620;}
  tbody tr.v-excellent{border-left-color:var(--signal);}
  tbody tr.v-good{border-left-color:#b7d95a;}
  tbody tr.v-poor{border-left-color:var(--amber);}
  tbody tr.v-bad{border-left-color:var(--bad);}
  .rank{color:var(--text-faint); font-size:11px;}
  .server-chip{
    display:inline-flex; align-items:center; gap:6px; color:var(--server); background:var(--server-bg);
    border:1px solid var(--server-border); border-radius:5px; padding:3px 8px; cursor:pointer; font-weight:600;
    transition:background .15s ease, border-color .15s ease;
  }
  .server-chip:hover{background:rgba(194,152,255,0.18); border-color:var(--server);}
  .server-chip .copy-icon{opacity:0; font-size:10.5px; font-weight:400; transition:opacity .15s ease; color:var(--server);}
  .server-chip:hover .copy-icon{opacity:.75;}
  .server-chip.copied{background:rgba(75,227,160,0.16); border-color:var(--signal-dim); color:var(--signal);}
  .server-chip.copied .copy-icon{opacity:1; color:var(--signal);}
  .muted{color:var(--text-faint);}
  .ip-chip{
    display:inline-flex; align-items:center; gap:6px; color:var(--ip); background:var(--ip-bg);
    border:1px solid var(--ip-border); border-radius:5px; padding:3px 8px; cursor:pointer;
    transition:background .15s ease, border-color .15s ease; position:relative;
  }
  .ip-chip:hover{background:rgba(111,208,255,0.18); border-color:var(--ip);}
  .ip-chip .copy-icon{opacity:0; font-size:10.5px; transition:opacity .15s ease; color:var(--ip);}
  .ip-chip:hover .copy-icon{opacity:.75;}
  .ip-chip.copied{background:rgba(75,227,160,0.16); border-color:var(--signal-dim); color:var(--signal);}
  .ip-chip.copied .copy-icon{opacity:1; color:var(--signal);}
  .badge{display:inline-block; padding:3px 9px; border-radius:20px; font-size:11px; font-family:var(--mono); letter-spacing:.03em; border:1px solid transparent;}
  .badge.excellent{background:#123324; color:var(--signal); border-color:var(--signal-dim);}
  .badge.good{background:#1c2712; color:#b7d95a; border-color:#3a4d1e;}
  .badge.poor{background:#2b210f; color:var(--amber); border-color:#4a3714;}
  .badge.bad{background:#2b1414; color:var(--bad); border-color:var(--bad-dim);}
  .score-bar-wrap{display:flex; align-items:center; gap:8px;}
  .score-bar{width:60px; height:5px; background:#0c1319; border-radius:3px; overflow:hidden; border:1px solid var(--line);}
  .score-bar-fill{height:100%;}
  .empty-state{padding:48px 20px; text-align:center; color:var(--text-faint); font-family:var(--mono); font-size:13px;}
  footer{margin-top:40px; padding-top:24px; border-top:1px solid var(--line-soft); color:var(--text-faint); font-size:12px;}
  footer a{color:var(--signal); text-decoration:none; font-weight:600;}
  footer a:hover{text-decoration:underline;}
  .tg-badge{display:inline-flex; align-items:center; gap:6px; background:#0c1319; border:1px solid var(--signal-dim);
    border-radius:20px; padding:6px 14px; font-family:var(--mono); font-size:12px; color:var(--text-dim); margin-bottom:16px;}
  footer details{margin-top:10px;}
  footer summary{cursor:pointer; color:var(--text-dim); font-family:var(--mono); font-size:12px;}
  footer .method{margin-top:10px; font-size:12px; line-height:1.7;}
  code{color:var(--text-dim);}
  .modal-overlay{
    position:fixed; inset:0; background:rgba(6,10,14,0.86); backdrop-filter:blur(4px);
    display:flex; align-items:center; justify-content:center; z-index:100; padding:20px;
  }
  .modal-card{
    background:linear-gradient(180deg, var(--panel), var(--panel-2)); border:1px solid var(--line);
    border-radius:14px; padding:36px 32px; max-width:440px; width:100%; text-align:center;
    box-shadow:0 24px 60px -20px rgba(0,0,0,0.8);
  }
  .modal-emoji{font-size:38px; margin-bottom:14px;}
  .modal-card h2{font-family:var(--mono); font-size:19px; margin:0 0 10px; color:var(--text); font-weight:600;}
  .modal-card p{color:var(--text-dim); font-size:14px; line-height:1.6; margin:0 0 22px;}
  .modal-btn-row{display:flex; gap:10px; justify-content:center; flex-wrap:wrap;}
  .modal-btn{
    background:var(--signal); color:#062018; border:none; border-radius:8px; font-family:var(--mono);
    font-weight:600; font-size:14px; padding:12px 26px; cursor:pointer; transition:background .15s ease;
  }
  .modal-btn:hover{background:#63eeb0;}
  .modal-btn.wide{width:100%;}
  .modal-btn.secondary{background:transparent; border:1px solid var(--line); color:var(--text-dim);}
  .modal-btn.secondary:hover{border-color:var(--text-dim); color:var(--text);}
  .modal-card.wide-card{max-width:520px; text-align:left;}
  html[dir="rtl"] .modal-card.wide-card{text-align:right;}
  .operator-list{max-height:280px; overflow-y:auto; border:1px solid var(--line); border-radius:8px; background:#0c1319; text-align:left;}
  html[dir="rtl"] .operator-list{text-align:right;}
  .operator-item{display:flex; align-items:center; padding:10px 14px; border-bottom:1px solid var(--line-soft);
    cursor:pointer; font-size:13px; color:var(--text); font-family:var(--sans); transition:background .12s ease;}
  .operator-item:last-child{border-bottom:none;}
  .operator-item:hover{background:#123324; color:var(--signal);}
  .operator-item.current{background:#0f1f18; color:var(--signal); font-weight:600;}
  .operator-badge{display:inline-flex; align-items:center; gap:6px; font-family:var(--mono); font-size:11.5px;
    color:var(--text-dim); background:#0c1319; border:1px solid var(--line); border-radius:20px; padding:5px 12px; margin-top:10px;}
  .operator-badge b{color:var(--signal); font-weight:600;}
  .operator-badge button{background:none; border:none; color:var(--text-faint); font-family:var(--mono); font-size:11px;
    cursor:pointer; text-decoration:underline; padding:0;}
  .operator-badge button:hover{color:var(--signal);}

  @media (max-width:640px){
    .wrap{padding:24px 16px 60px;}
    .hero{gap:10px; padding-bottom:20px; margin-bottom:24px;}
    .hero-eyebrow{font-size:10.5px; letter-spacing:.08em;}
    .hero p{font-size:13.5px;}
    .hero-note{font-size:11.5px;}
    .panel{padding:16px;}
    .row2{grid-template-columns:1fr; gap:10px;}
    .run-row{flex-direction:column;}
    .pause-btn{width:100%;}
    .mode-toggle{flex-wrap:wrap;}
    .mode-opt{font-size:11.5px; padding:9px 6px; flex-basis:100%;}
    .provider-toolbar{flex-wrap:wrap;}
    .provider-toolbar input[type=text]{flex-basis:100%;}
    .mini-btn{flex:1;}
    .results-header{flex-direction:column; align-items:flex-start;}
    .results-actions{width:100%;}
    .results-actions .dl{flex:1 1 calc(50% - 8px); text-align:center;}
    .filter{flex:1 1 calc(50% - 8px);}
    .modal-card{padding:26px 20px;}
    .modal-card h2{font-size:17px;}
    .modal-card p{font-size:13px;}
    .modal-btn{padding:12px 18px; font-size:13px;}
    .scan-status-row{flex-wrap:wrap; gap:4px;}
    .provider-item-row{flex-wrap:wrap; row-gap:4px;}
    .provider-item-row .p-name{flex-basis:100%;}
    .score-bar{width:44px;}
  }
  @media (max-width:420px){
    .hero h1{font-size:24px;}
    .modal-emoji{font-size:30px;}
    .results-actions .dl{flex-basis:100%;}
    .filter{flex-basis:100%;}
    .operator-list, .provider-list{max-height:220px;}
  }
</style>
</head>
<body>
<canvas id="bgCanvas"></canvas>

<div class="modal-overlay" id="langModal">
  <div class="modal-card">
    <div class="modal-emoji">👋</div>
    <h2>Hey! Which language works for you?</h2>
    <p>زبان مورد نظرت رو انتخاب کن</p>
    <div class="modal-btn-row">
      <button class="modal-btn" id="pickEnglish">English</button>
      <button class="modal-btn" id="pickPersian">فارسی</button>
    </div>
  </div>
</div>

<div class="modal-overlay" id="warnModal" style="display:none;">
  <div class="modal-card">
    <div class="modal-emoji">⚠️</div>
    <h2 data-i18n="warnTitle">Quick heads-up before you start</h2>
    <p data-i18n="warnBody">Turn off any VPN, proxy, or custom DNS you're currently using. This tool tests your real, raw connection — if a VPN or proxy is active, the results won't reflect what your network can actually do.</p>
    <div class="modal-btn-row">
      <button class="modal-btn wide" id="warnOkBtn" data-i18n="warnBtn">Got it, let's go</button>
    </div>
  </div>
</div>

<div class="modal-overlay" id="operatorModal" style="display:none;">
  <div class="modal-card wide-card">
    <div class="modal-emoji">📶</div>
    <h2 data-i18n="operatorTitle">Quick one — who's your network operator?</h2>
    <p data-i18n="operatorBody">This helps label your results and snapshot properly. Pick the ISP/mobile carrier you're actually connected through right now.</p>
    <input type="text" id="operatorSearch" data-i18n-placeholder="operatorSearchPh" placeholder="Search operators…" style="margin-bottom:12px;">
    <div class="operator-list" id="operatorList"></div>
    <div class="modal-btn-row" style="margin-top:16px;">
      <button class="modal-btn secondary" id="operatorOtherBtn" data-i18n="operatorOtherBtn">Not sure / Other</button>
    </div>
  </div>
</div>

<div class="modal-overlay" id="scanOrderModal" style="display:none;">
  <div class="modal-card wide-card">
    <div class="modal-emoji">🔀</div>
    <h2 data-i18n="selectedRangesTitle">Scan priority (drag to reorder)</h2>
    <p data-i18n="selectedRangesHint">Used only in "In order" mode — providers are scanned top to bottom.</p>
    <div id="selectedRangesList"></div>
    <div class="modal-btn-row" style="margin-top:16px;">
      <button class="modal-btn wide" id="scanOrderDoneBtn" data-i18n="doneBtn">Done</button>
    </div>
  </div>
</div>

<div class="wrap">
  <div class="hero">
    <div class="hero-eyebrow"><span class="dot"></span> <span data-i18n="heroEyebrow">Runs locally · real DNS · real ICMP ping · real TLS check</span></div>
    <h1>Signal Check</h1>
    <p data-i18n="heroP">Test a list of DNS resolvers against a target domain. For each one: does it resolve, is the resolved IP actually reachable from your connection, how much packet loss and latency, and does it serve genuine content for that domain. Ranked best to worst, one-click export.</p>
    <p class="hero-note" data-i18n="heroNote">Every test below is executed by the Python process running on your machine — a real DNS query, a real ICMP ping, a real TLS handshake to the resolved IP with the correct hostname. Nothing is sent to a remote server.</p>
    <div id="operatorBadgeWrap"></div>
  </div>

  <div class="grid">
    <div class="panel">
      <h2 data-i18n="dnsServersTitle">01 · DNS Servers</h2>

      <div class="mode-toggle" style="margin-bottom:14px;">
        <button type="button" class="mode-opt active" id="tabManualBtn" data-i18n="tabManual">Manual list</button>
        <button type="button" class="mode-opt" id="tabProvidersBtn" data-i18n="tabProviders">Provider ranges</button>
        <button type="button" class="mode-opt" id="tabPublicDnsBtn" data-i18n="tabPublicDns">Public DNS</button>
      </div>

      <div id="manualTab">
        <p class="sub" data-i18n="manualSub">One per line. Plain IP, <code>ip:port</code> for a non-standard port, or a hostname (resolved locally first).</p>
        <label class="field">
          <textarea id="dnsList" spellcheck="false" placeholder="1.1.1.1
8.8.8.8
9.9.9.9
178.22.122.100
185.51.200.2"></textarea>
        </label>
      </div>

      <div id="providersTab" style="display:none;">
        <p class="sub" data-i18n="providersSub">Pick one or more Iranian ISP/provider ranges below. We'll scan a sample of IPs from inside them to find working DNS servers.</p>
        <div class="provider-toolbar">
          <input type="text" id="providerSearch" data-i18n-placeholder="providersSearchPh" placeholder="Search providers…">
          <button type="button" class="mini-btn" id="providerSelectAll" data-i18n="selectAllBtn">Select all</button>
          <button type="button" class="mini-btn" id="providerClearAll" data-i18n="clearAllBtn">Clear all</button>
        </div>
        <div class="provider-list" id="providerList"></div>

        <div class="row2" style="margin-top:14px;">
          <label class="field">
            <span class="lbl" data-i18n="maxIpsLbl">Max IPs to scan (total)</span>
            <input type="number" id="maxIps" value="150" min="10">
          </label>
          <label class="field">
            <span class="lbl" data-i18n="orderModeLbl">Scan order</span>
            <div class="mode-toggle" style="margin-bottom:0;">
              <button type="button" class="mode-opt active" id="orderSeqBtn" data-i18n="orderSequential">In order</button>
              <button type="button" class="mode-opt" id="orderRandBtn" data-i18n="orderRandom">Random</button>
            </div>
          </label>
        </div>
        <div class="hint" data-i18n="maxIpsHint">Kept low on purpose — every extra IP adds real scan time (DNS + ping + TLS check each). Spread across all the ranges you pick below.</div>

        <button type="button" class="mini-btn scan-order-btn" id="openScanOrderBtn" style="display:none;">
          <span data-i18n="scanOrderBtn">Scan priority</span> <span id="scanOrderCount"></span>
        </button>
      </div>

      <div id="publicDnsTab" style="display:none;">
        <p class="sub" data-i18n="publicDnsSub">Well-known public resolvers — pick any you want tested alongside or instead of local providers.</p>
        <div class="provider-toolbar">
          <span></span>
          <button type="button" class="mini-btn" id="publicDnsSelectAll" data-i18n="selectAllBtn">Select all</button>
          <button type="button" class="mini-btn" id="publicDnsClearAll" data-i18n="clearAllBtn">Clear all</button>
        </div>
        <div class="provider-list" id="publicDnsList"></div>
      </div>

      <details class="advanced" id="advDetails">
        <summary data-i18n="advancedSettings">Advanced settings</summary>
        <div class="row2">
          <label class="field">
            <span class="lbl" data-i18n="roundsLbl">Ping count (rounds)</span>
            <input type="number" id="rounds" value="4" min="1" max="10">
          </label>
          <label class="field">
            <span class="lbl" data-i18n="timeoutLbl">Timeout (seconds)</span>
            <input type="number" id="timeoutS" value="3" min="1" max="15" step="0.5">
          </label>
        </div>
        <label class="field">
          <span class="lbl" data-i18n="concurrencyLbl">Concurrency (parallel server/domain pairs)</span>
          <input type="number" id="concurrency" value="6" min="1" max="32">
        </label>
      </details>
    </div>

    <div class="panel">
      <h2 data-i18n="targetTitle">02 &middot; Target</h2>
      <p class="sub" data-i18n="targetSub">Domain(s) you want to reach. Add more than one to check the whole delivery chain (e.g. the site plus its CDN/video host).</p>
      <label class="field">
        <span class="lbl" data-i18n="domainsLbl">Domains (comma or newline separated)</span>
        <textarea id="domainList" spellcheck="false" style="min-height:80px">youtube.com
www.youtube.com
googlevideo.com</textarea>
      </label>

      <div class="mode-toggle" role="radiogroup">
        <button type="button" class="mode-opt active" id="modeNormalBtn" data-i18n="modeNormal">Normal test</button>
        <button type="button" class="mode-opt" id="modeStressBtn" data-i18n="modeStress">Stress test</button>
      </div>
      <div class="hint" id="modeHint" data-i18n="modeNormalHint">One pass per DNS server — fast, good for a quick check.</div>

      <div class="row2" id="stressOptions" style="display:none; margin-top:12px;">
        <label class="field">
          <span class="lbl" data-i18n="stagesLbl">Stages</span>
          <input type="number" id="stages" value="3" min="2" max="10">
        </label>
        <label class="field">
          <span class="lbl" data-i18n="stageIntervalLbl">Interval between stages (sec)</span>
          <input type="number" id="stageInterval" value="5" min="1" max="120">
        </label>
      </div>

      <div class="tests-estimate" id="testsEstimate"></div>
      <div class="run-row">
        <button class="run" id="runBtn" data-i18n="runBtn">Run signal check</button>
        <button class="pause-btn" id="pauseBtn" style="display:none;" data-i18n="pauseBtn">Pause</button>
      </div>
      <div class="progress-wrap" id="progressWrap">
        <div class="progress-bar"><div class="progress-fill" id="progressFill"></div></div>
        <div class="progress-label" id="progressLabel" data-i18n="idle">Idle</div>
      </div>
      <canvas id="liveChart" class="live-chart"></canvas>
      <div class="scan-status" id="scanStatus" style="display:none;"></div>
    </div>
  </div>

  <div id="resultsSection" style="display:none;">
    <div class="results-header">
      <h2 data-i18n="resultsTitle">Results</h2>
      <div class="results-actions">
        <select class="filter" id="domainFilter"><option value="__all__" data-i18n="filterAllDomains">All domains</option></select>
        <select class="filter" id="statusFilter">
          <option value="__all__" data-i18n="filterAllResults">All results</option>
          <option value="working" data-i18n="filterWorking">Working only</option>
          <option value="excellent" data-i18n="filterExcellent">Excellent only</option>
          <option value="top10" data-i18n="filterTop10">Top 10 by score</option>
        </select>
        <button class="dl" id="snapshotBtn" data-i18n="snapshotBtn" title="Uses each server's best-performing domain result">Snapshot Result</button>
        <button class="dl" id="copyServers" data-i18n="copyServersBtn">Copy DNS servers</button>
        <button class="dl" id="copyResults" data-i18n="copyResultsBtn">Copy results</button>
        <button class="dl" id="downloadCsv" data-i18n="downloadCsvBtn">Download CSV</button>
        <button class="dl" id="downloadJson" data-i18n="downloadJsonBtn">Download JSON</button>
        <button class="dl" id="clearResults" data-i18n="clearBtn">Clear</button>
      </div>
    </div>
    <div class="summary-bar" id="summaryBar"></div>
    <div class="table-wrap">
      <table id="resultsTable" class="ltr-table" dir="ltr">
        <colgroup>
          <col style="width:3%"><col style="width:15%"><col style="width:12%"><col style="width:15%">
          <col style="width:12%"><col style="width:13%"><col style="width:9%"><col style="width:12%"><col style="width:9%">
        </colgroup>
        <thead><tr>
          <th data-sort="rank">#</th>
          <th data-sort="server">DNS Server</th>
          <th data-sort="domain">Domain</th>
          <th data-sort="ip">Resolved IP</th>
          <th data-sort="ping">Ping / Loss</th>
          <th data-sort="tls">Content</th>
          <th data-sort="stability">Stability</th>
          <th data-sort="score">Score</th>
          <th data-sort="verdict">Verdict</th>
        </tr></thead>
        <tbody id="resultsBody"></tbody>
      </table>
    </div>
  </div>
  <div class="empty-state" id="emptyState" data-i18n="emptyState">No results yet — add your DNS list and run a check.</div>

  <footer>
    <div class="tg-badge">📡 Built by <a href="https://t.me/MicroLab_SecZero" target="_blank" rel="noopener">@MicroLab_SecZero</a> on Telegram</div>
    <div data-i18n="footerLine">Signal Check runs entirely on this machine. It opens real sockets to the DNS servers and IPs you list — treat any server you don't already trust with the same caution you would with any network tool.</div>
    <details>
      <summary data-i18n="scoringSummary">How the scoring works</summary>
      <div class="method" data-i18n="scoringBody" data-i18n-html>
        <strong>Resolution (20 pts):</strong> a real DNS query sent directly to the server's IP (UDP, with an automatic TCP retry if the reply is truncated or UDP is filtered).<br>
        <strong>Ping (25 pts):</strong> real ICMP ping via your OS's <code>ping</code> command — actual packet loss, actual round-trip time.<br>
        <strong>Latency (15 pts):</strong> curve on the ping average — faster scores higher.<br>
        <strong>Content check (40 pts):</strong> connects to the resolved IP directly, but presents the real target hostname as the TLS SNI and HTTP Host header — the same thing curl's <code>--resolve</code> flag does. A valid certificate plus a 2xx/3xx response means this IP is genuinely serving that domain, not a block page or unrelated host.
      </div>
    </details>
  </footer>
</div>

<script>
(() => {
  'use strict';
  const canvas = document.getElementById('bgCanvas');
  const ctx = canvas.getContext('2d');
  let w = 0, h = 0, dpr = Math.min(2, window.devicePixelRatio || 1);
  let active = false;
  let t = 0;

  const VERDICT_COLOR = {
    excellent: '#4be3a0', good: '#b7d95a', poor: '#f2b03d', blocked: '#ef5b5b', unresolved: '#ef5b5b',
  };

  function resize() {
    w = window.innerWidth; h = window.innerHeight;
    canvas.width = w * dpr; canvas.height = h * dpr;
    canvas.style.width = w + 'px'; canvas.style.height = h + 'px';
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }
  window.addEventListener('resize', resize);
  resize();

  const waves = [
    { amp: 18, baseAmp: 18, speed: 0.010, freq: 0.006, phase: 0, y: 0.28, color: '77,227,160', width: 1.4 },
    { amp: 12, baseAmp: 12, speed: 0.016, freq: 0.010, phase: 2, y: 0.55, color: '111,208,255', width: 1.1 },
    { amp: 9,  baseAmp: 9,  speed: 0.007, freq: 0.014, phase: 4, y: 0.78, color: '242,176,61', width: 1 },
  ];

  function drawGrid() {
    const step = 64;
    ctx.strokeStyle = 'rgba(255,255,255,0.025)';
    ctx.lineWidth = 1;
    for (let x = 0; x < w; x += step) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, h); ctx.stroke(); }
    for (let y = 0; y < h; y += step) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke(); }
  }

  function drawWave(wv) {
    const targetAmp = active ? wv.baseAmp * 1.9 : wv.baseAmp;
    wv.amp += (targetAmp - wv.amp) * 0.02;
    const baseY = h * wv.y;
    ctx.beginPath();
    for (let x = 0; x <= w; x += 4) {
      const y = baseY + Math.sin(x * wv.freq + wv.phase) * wv.amp
              + Math.sin(x * wv.freq * 2.7 + wv.phase * 1.3) * (wv.amp * 0.25);
      if (x === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    }
    ctx.strokeStyle = `rgba(${wv.color}, ${active ? 0.28 : 0.14})`;
    ctx.lineWidth = wv.width;
    ctx.shadowColor = `rgba(${wv.color}, 0.5)`;
    ctx.shadowBlur = active ? 8 : 3;
    ctx.stroke();
    ctx.shadowBlur = 0;
    wv.phase += wv.speed * (active ? 1.6 : 1);
  }

  function frame() {
    ctx.clearRect(0, 0, w, h);
    drawGrid();
    waves.forEach(drawWave);
    t++;
    requestAnimationFrame(frame);
  }
  requestAnimationFrame(frame);

  window.SignalBG = {
    setActive(v) { active = v; },
  };

  const liveCanvas = document.getElementById('liveChart');
  if (liveCanvas) {
    let lctx, lw = 0, lh = 0, ldpr = Math.min(2, window.devicePixelRatio || 1);
    const bars = [];
    const MAX_BARS = 160;

    function resizeLive() {
      const rect = liveCanvas.getBoundingClientRect();
      lw = rect.width; lh = rect.height;
      if (lw === 0 || lh === 0) return;
      liveCanvas.width = lw * ldpr; liveCanvas.height = lh * ldpr;
      lctx = liveCanvas.getContext('2d');
      lctx.setTransform(ldpr, 0, 0, ldpr, 0, 0);
      drawLive();
    }
    window.addEventListener('resize', resizeLive);
    setTimeout(resizeLive, 50);

    function drawLive() {
      if (!lctx) return;
      lctx.clearRect(0, 0, lw, lh);
      if (bars.length === 0) return;
      const gap = 3;
      const barW = Math.max(3, Math.min(9, lw / MAX_BARS - gap));
      let x = lw - bars.length * (barW + gap);
      bars.forEach((b) => {
        const bh = Math.max(2, (b.score / 100) * (lh - 6));
        const grad = lctx.createLinearGradient(0, lh - bh, 0, lh);
        grad.addColorStop(0, b.color);
        grad.addColorStop(1, 'rgba(0,0,0,0)');
        lctx.fillStyle = grad;
        lctx.globalAlpha = 0.9;
        lctx.fillRect(x, lh - bh, barW, bh);
        lctx.globalAlpha = 1;
        x += barW + gap;
      });
    }

    window.LiveChart = {
      reset() { bars.length = 0; drawLive(); },
      push(score, verdict) {
        bars.push({ score: score || 0, color: VERDICT_COLOR[verdict] || '#8ca0aa' });
        if (bars.length > MAX_BARS) bars.shift();
        drawLive();
      },
    };
  }
})();
</script>
<script>
(() => {
  'use strict';

  const I18N = {
    en: {
      pageTitle: 'Signal Check — local DNS reachability tester',
      heroEyebrow: 'Runs locally · real DNS · real ICMP ping · real TLS check',
      heroP: 'Test a list of DNS resolvers against a target domain. For each one: does it resolve, is the resolved IP actually reachable from your connection, how much packet loss and latency, and does it serve genuine content for that domain. Ranked best to worst, one-click export.',
      heroNote: 'Every test below is executed by the Python process running on your machine — a real DNS query, a real ICMP ping, a real TLS handshake to the resolved IP with the correct hostname. Nothing is sent to a remote server.',
      dnsServersTitle: '01 · DNS Servers',
      tabManual: 'Manual list',
      tabProviders: 'Provider ranges',
      tabPublicDns: 'Public DNS',
      publicDnsSub: 'Well-known public resolvers — pick any you want tested alongside or instead of local providers.',
      selectAllBtn: 'Select all',
      clearAllBtn: 'Clear all',
      operatorTitle: "Quick one — who's your network operator?",
      operatorBody: "This helps label your results and snapshot properly. Pick the ISP/mobile carrier you're actually connected through right now.",
      operatorSearchPh: 'Search operators…',
      operatorOtherBtn: "Not sure / Other",
      operatorConfirmBtn: 'Continue',
      operatorChangeLbl: 'Change',
      operatorLbl: 'Operator',
      manualSub: 'One per line. Plain IP, ip:port for a non-standard port, or a hostname (resolved locally first).',
      advancedSettings: 'Advanced settings',
      roundsLbl: 'Ping count (rounds)',
      timeoutLbl: 'Timeout (seconds)',
      concurrencyLbl: 'Concurrency (parallel server/domain pairs)',
      providersSub: "Pick one or more Iranian ISP/provider ranges below. We'll scan a sample of IPs from inside them to find working DNS servers.",
      providersSearchPh: 'Search providers…',
      maxIpsLbl: 'Max IPs to scan (total)',
      maxIpsHint: 'Kept low on purpose — every extra IP adds real scan time (DNS + ping + TLS check each). Spread across all the ranges you pick below.',
      orderModeLbl: 'Scan order',
      orderSequential: 'In order',
      orderRandom: 'Random',
      selectedRangesTitle: 'Scan priority (drag to reorder)',
      selectedRangesHint: 'Used only in "In order" mode — providers are scanned top to bottom.',
      scanOrderBtn: 'Scan priority',
      doneBtn: 'Done',
      noProvidersSelected: 'Pick at least one provider above.',
      rangesUnit: 'ranges',
      limitReached: 'Provider limit reached — deselect one to add another.',
      targetTitle: '02 · Target',
      targetSub: 'Domain(s) you want to reach. Add more than one to check the whole delivery chain (e.g. the site plus its CDN/video host).',
      domainsLbl: 'Domains (comma or newline separated)',
      modeNormal: 'Normal test',
      modeStress: 'Stress test',
      modeNormalHint: 'One pass per DNS server — fast, good for a quick check.',
      modeStressHint: 'Repeats the full test over several stages with a delay between them, so you can catch a resolver that works once and then drops.',
      stagesLbl: 'Stages',
      stageIntervalLbl: 'Interval between stages (sec)',
      runBtn: 'Run signal check',
      runningBtn: 'Testing…',
      pauseBtn: 'Pause',
      resumeBtn: 'Resume',
      idle: 'Idle',
      scanStatusIps: 'IPs',
      scanStatusTests: 'Tests',
      scanStatusScanned: 'scanned',
      scanStatusLeft: 'left',
      scanStatusOf: 'of',
      resultsTitle: 'Results',
      filterAllDomains: 'All domains',
      filterAllResults: 'All results',
      filterWorking: 'Working only',
      filterExcellent: 'Excellent only',
      filterTop10: 'Top 10 by score',
      snapshotBtn: 'Snapshot Result',
      copyServersBtn: 'Copy DNS servers',
      copyResultsBtn: 'Copy results',
      downloadCsvBtn: 'Download CSV',
      downloadJsonBtn: 'Download JSON',
      clearBtn: 'Clear',
      thRank: '#', thServer: 'DNS Server', thDomain: 'Domain', thIp: 'Resolved IP',
      thPingLoss: 'Ping / Loss', thContent: 'Content', thStability: 'Stability', thScore: 'Score', thVerdict: 'Verdict',
      emptyState: 'No results yet — add your DNS list and run a check.',
      noFilterMatch: 'No results match this filter.',
      runningState: 'Running tests…',
      footerLine: "Signal Check runs entirely on this machine. It opens real sockets to the DNS servers and IPs you list — treat any server you don't already trust with the same caution you would with any network tool.",
      scoringSummary: 'How the scoring works',
      scoringBody: '<strong>Resolution (20 pts):</strong> a real DNS query sent directly to the server\'s IP (UDP, with an automatic TCP retry if the reply is truncated or UDP is filtered).<br><strong>Ping (25 pts):</strong> real ICMP ping via your OS\'s <code>ping</code> command — actual packet loss, actual round-trip time.<br><strong>Latency (15 pts):</strong> curve on the ping average — faster scores higher.<br><strong>Content check (40 pts):</strong> connects to the resolved IP directly, but presents the real target hostname as the TLS SNI and HTTP Host header — the same thing curl\'s <code>--resolve</code> flag does. A valid certificate plus a 2xx/3xx response means this IP is genuinely serving that domain, not a block page or unrelated host.',
      warnTitle: 'Quick heads-up before you start',
      warnBody: "Turn off any VPN, proxy, or custom DNS you're currently using. This tool tests your real, raw connection — if a VPN or proxy is active, the results won't reflect what your network can actually do.",
      warnBtn: "Got it, let's go",
      alertNeedServerDomain: 'Add at least one DNS server and one target domain.',
      alertNoResultsYet: 'No results yet — run a test first.',
      testsEstimateStages: (ips, domains, stages, total) => `≈ <b>${ips}</b> IPs × ${domains} domain(s) × ${stages} stages = <b>${total}</b> tests total`,
      testsEstimate: (ips, domains, total) => `≈ <b>${ips}</b> IPs × ${domains} domain(s) = <b>${total}</b> tests total`,
    },
    fa: {
      pageTitle: 'سیگنال چک — تست DNS روی سیستم خودت',
      heroEyebrow: 'کاملاً لوکال · DNS واقعی · پینگ ICMP واقعی · چک واقعی TLS',
      heroP: 'یه لیست از سرورهای DNS رو در برابر یه دامنه‌ی هدف تست کن. برای هر کدوم می‌بینی: آیا ریزالو می‌شه، آی‌پی برگشتی واقعاً از نت خودت قابل دسترسیه یا نه، چقدر پکت لاست و تاخیر داره، و آیا واقعاً محتوای همون دامنه رو سرو می‌کنه. نتایج از بهترین به بدترین رتبه‌بندی می‌شن و با یه کلیک خروجی می‌گیری.',
      heroNote: 'همه‌ی تست‌های پایین توسط همین برنامه‌ی پایتون که روی سیستم خودته اجرا می‌شن — یه کوئری واقعی DNS، یه پینگ واقعی ICMP، یه هندشیک واقعی TLS با آی‌پی ریزالو شده و هاست‌نیم درست. هیچی به هیچ سروری فرستاده نمی‌شه.',
      dnsServersTitle: '۰۱ · سرورهای DNS',
      tabManual: 'لیست دستی',
      tabProviders: 'رنج‌های اپراتورها',
      tabPublicDns: 'DNS عمومی',
      publicDnsSub: 'سرورهای DNS عمومی و شناخته‌شده — هر کدوم رو که می‌خوای کنار (یا به‌جای) اپراتورهای ایرانی تست بشه انتخاب کن.',
      selectAllBtn: 'انتخاب همه',
      clearAllBtn: 'پاک کردن همه',
      operatorTitle: 'یه سوال کوچیک — اپراتورت چیه؟',
      operatorBody: 'این کمک می‌کنه نتایج و اسنپ‌شاتت درست لیبل بخورن. همون اپراتور/شرکتی که الان واقعاً باهاش وصلی رو انتخاب کن.',
      operatorSearchPh: 'جستجوی اپراتور…',
      operatorOtherBtn: 'مطمئن نیستم / یه مورد دیگه',
      operatorConfirmBtn: 'ادامه',
      operatorChangeLbl: 'تغییر',
      operatorLbl: 'اپراتور',
      manualSub: 'هر خط یه مورد. آی‌پی ساده، ip:port برای پورت غیر پیش‌فرض، یا یه هاست‌نیم (اول لوکال ریزالو می‌شه).',
      advancedSettings: 'تنظیمات پیشرفته',
      roundsLbl: 'تعداد پینگ (rounds)',
      timeoutLbl: 'تایم‌اوت (ثانیه)',
      concurrencyLbl: 'همزمانی (تعداد جفت سرور/دامنه به‌صورت موازی)',
      providersSub: 'یک یا چند رنج اپراتور ایرانی رو از پایین انتخاب کن. ما یه نمونه از آی‌پی‌های داخل اون رنج‌ها رو اسکن می‌کنیم تا سرورهای DNS فعال رو پیدا کنیم.',
      providersSearchPh: 'جستجوی اپراتور…',
      maxIpsLbl: 'حداکثر آی‌پی برای اسکن (مجموع)',
      maxIpsHint: 'عمداً پایین نگه‌داشته شده — هر آی‌پی اضافه، زمان واقعی اسکن رو بیشتر می‌کنه (چون برای هر کدوم DNS + پینگ + چک TLS انجام می‌شه). بین همه‌ی رنج‌هایی که پایین انتخاب می‌کنی پخش می‌شه.',
      orderModeLbl: 'ترتیب اسکن',
      orderSequential: 'به ترتیب',
      orderRandom: 'تصادفی',
      selectedRangesTitle: 'اولویت اسکن (برای تغییر ترتیب، بکش)',
      selectedRangesHint: 'فقط تو حالت «به ترتیب» استفاده می‌شه — اپراتورها از بالا به پایین اسکن می‌شن.',
      scanOrderBtn: 'اولویت اسکن',
      doneBtn: 'تمام',
      noProvidersSelected: 'حداقل یه اپراتور از بالا انتخاب کن.',
      rangesUnit: 'رنج',
      limitReached: 'به سقف تعداد اپراتور رسیدی — یکی رو بردار تا بتونی یکی دیگه اضافه کنی.',
      targetTitle: '۰۲ · هدف',
      targetSub: 'دامنه (یا دامنه‌هایی) که می‌خوای بهش برسی. بیشتر از یکی اضافه کن تا کل زنجیره رو چک کنی (مثلاً خود سایت به‌علاوه‌ی سرور CDN/ویدیوش).',
      domainsLbl: 'دامنه‌ها (با کاما یا خط جدید جدا کن)',
      modeNormal: 'تست عادی',
      modeStress: 'استرس تست',
      modeNormalHint: 'یه بار تست برای هر سرور DNS — سریع، برای یه چک سریع خوبه.',
      modeStressHint: 'کل تست رو چند مرحله با فاصله بین‌شون تکرار می‌کنه، تا بفهمی کدوم سرور یه بار کار می‌کنه و بعد قطع می‌شه.',
      stagesLbl: 'تعداد مرحله',
      stageIntervalLbl: 'فاصله بین مرحله‌ها (ثانیه)',
      runBtn: 'شروع تست',
      runningBtn: 'در حال تست…',
      pauseBtn: 'مکث',
      resumeBtn: 'ادامه',
      idle: 'آماده',
      scanStatusIps: 'آی‌پی',
      scanStatusTests: 'تست',
      scanStatusScanned: 'اسکن‌شده',
      scanStatusLeft: 'باقی‌مانده',
      scanStatusOf: 'از',
      resultsTitle: 'نتایج',
      filterAllDomains: 'همه‌ی دامنه‌ها',
      filterAllResults: 'همه‌ی نتایج',
      filterWorking: 'فقط سالم‌ها',
      filterExcellent: 'فقط عالی‌ها',
      filterTop10: '۱۰ تای برتر',
      snapshotBtn: 'گرفتن اسنپ‌شات',
      copyServersBtn: 'کپی سرورهای DNS',
      copyResultsBtn: 'کپی نتایج',
      downloadCsvBtn: 'دانلود CSV',
      downloadJsonBtn: 'دانلود JSON',
      clearBtn: 'پاک کردن',
      thRank: '#', thServer: 'سرور DNS', thDomain: 'دامنه', thIp: 'آی‌پی',
      thPingLoss: 'پینگ / لاست', thContent: 'محتوا', thStability: 'پایداری', thScore: 'امتیاز', thVerdict: 'نتیجه',
      emptyState: 'هنوز نتیجه‌ای نیست — لیست DNS رو اضافه کن و تست رو بزن.',
      noFilterMatch: 'هیچ نتیجه‌ای با این فیلتر مطابقت نداره.',
      runningState: 'در حال اجرای تست‌ها…',
      footerLine: 'سیگنال چک کاملاً روی همین سیستم اجرا می‌شه. این ابزار به سرورهای DNS و آی‌پی‌هایی که لیست می‌کنی، کانکشن واقعی برقرار می‌کنه — با هر سروری که بهش اعتماد نداری، همون احتیاطی رو داشته باش که با هر ابزار شبکه‌ی دیگه‌ای داری.',
      scoringSummary: 'امتیازدهی چطور کار می‌کنه',
      scoringBody: '<strong>ریزالو شدن (۲۰ امتیاز):</strong> یه کوئری واقعی DNS که مستقیم به آی‌پی سرور فرستاده می‌شه (UDP، با ریترای خودکار روی TCP اگه جواب truncate بشه یا UDP فیلتر باشه).<br><strong>پینگ (۲۵ امتیاز):</strong> پینگ واقعی ICMP از طریق دستور <code>ping</code> سیستم‌عاملت — پکت لاست واقعی، تاخیر رفت‌وبرگشت واقعی.<br><strong>تاخیر (۱۵ امتیاز):</strong> بر اساس میانگین پینگ — هرچی سریع‌تر، امتیاز بیشتر.<br><strong>چک محتوا (۴۰ امتیاز):</strong> مستقیم به آی‌پی ریزالو شده وصل می‌شه، ولی هاست‌نیم واقعی هدف رو به‌عنوان SNI تی‌ال‌اس و هدر Host می‌فرسته — دقیقاً کاری که فلگ <code>--resolve</code> توی curl انجام می‌ده. یه گواهی معتبر به‌همراه پاسخ 2xx یا 3xx یعنی این آی‌پی واقعاً همون دامنه رو سرو می‌کنه، نه یه صفحه‌ی مسدودسازی یا یه هاست بی‌ربط.',
      warnTitle: 'قبل از شروع، یه نکته‌ی مهم',
      warnBody: 'هر وی‌پی‌ان، پروکسی، یا DNS دستی که الان روشنه رو خاموش کن. این ابزار داره کانکشن واقعی و خام خودت رو تست می‌کنه — اگه وی‌پی‌ان یا پروکسی روشن باشه، نتایج نشون‌دهنده‌ی توانایی واقعی نت خودت نخواهد بود.',
      warnBtn: 'باشه، بزن بریم',
      alertNeedServerDomain: 'حداقل یه سرور DNS و یه دامنه‌ی هدف اضافه کن.',
      alertNoResultsYet: 'هنوز نتیجه‌ای نیست — اول یه تست بزن.',
      testsEstimateStages: (ips, domains, stages, total) => `≈ <b>${ips}</b> آی‌پی × ${domains} دامنه × ${stages} مرحله = <b>${total}</b> تست`,
      testsEstimate: (ips, domains, total) => `≈ <b>${ips}</b> آی‌پی × ${domains} دامنه = <b>${total}</b> تست`,
    },
  };

  let currentLang = localStorage.getItem('signalcheck_lang') || 'en';

  function t(key, ...args) {
    const dict = I18N[currentLang] || I18N.en;
    const val = dict[key] !== undefined ? dict[key] : (I18N.en[key] !== undefined ? I18N.en[key] : key);
    return typeof val === 'function' ? val(...args) : val;
  }

  function applyI18n() {
    document.title = t('pageTitle');
    document.documentElement.lang = currentLang;
    document.documentElement.dir = currentLang === 'fa' ? 'rtl' : 'ltr';
    document.querySelectorAll('[data-i18n]').forEach((elx) => {
      const key = elx.getAttribute('data-i18n');
      const val = t(key);
      if (elx.hasAttribute('data-i18n-html')) elx.innerHTML = val;
      else elx.textContent = val;
    });
    document.querySelectorAll('[data-i18n-placeholder]').forEach((elx) => {
      elx.placeholder = t(elx.getAttribute('data-i18n-placeholder'));
    });
    if (window.SignalI18nExtra) window.SignalI18nExtra();
  }

  function setLanguage(lang) {
    currentLang = lang === 'fa' ? 'fa' : 'en';
    localStorage.setItem('signalcheck_lang', currentLang);
    applyI18n();
  }

  window.SignalI18n = { t, applyI18n, setLanguage, getLang: () => currentLang };
  window.t = t;

  const langModal = document.getElementById('langModal');
  const warnModal = document.getElementById('warnModal');
  const onboarded = localStorage.getItem('signalcheck_onboarded');

  function showWarnModal() {
    applyI18n();
    langModal.style.display = 'none';
    warnModal.style.display = 'flex';
  }

  document.getElementById('pickEnglish').addEventListener('click', () => { setLanguage('en'); showWarnModal(); });
  document.getElementById('pickPersian').addEventListener('click', () => { setLanguage('fa'); showWarnModal(); });
  document.getElementById('warnOkBtn').addEventListener('click', () => {
    localStorage.setItem('signalcheck_onboarded', '1');
    warnModal.style.display = 'none';
  });

  if (onboarded) {
    langModal.style.display = 'none';
    applyI18n();
  }
})();
</script>
<script>
(() => {
  'use strict';

  const el = (id) => document.getElementById(id);
  const runBtn = el('runBtn');
  const pauseBtn = el('pauseBtn');
  const progressWrap = el('progressWrap');
  const progressFill = el('progressFill');
  const progressLabel = el('progressLabel');
  const resultsSection = el('resultsSection');
  const emptyState = el('emptyState');
  const resultsBody = el('resultsBody');
  const domainFilterEl = el('domainFilter');
  const statusFilterEl = el('statusFilter');

  let allResults = [];
  let aggMap = new Map();
  let sortState = { key: 'score', dir: -1 };
  let running = false;
  let isPaused = false;
  let currentJobId = null;
  let testMode = 'normal';
  let userOperator = localStorage.getItem('signalcheck_operator_v2') || null;

  const modeNormalBtn = el('modeNormalBtn');
  const modeStressBtn = el('modeStressBtn');
  const stressOptions = el('stressOptions');
  const modeHint = el('modeHint');

  function setTestMode(mode) {
    testMode = mode;
    modeNormalBtn.classList.toggle('active', mode === 'normal');
    modeStressBtn.classList.toggle('active', mode === 'stress');
    stressOptions.style.display = mode === 'stress' ? 'grid' : 'none';
    modeHint.textContent = mode === 'stress'
      ? t('modeStressHint')
      : t('modeNormalHint');
    updateTestsEstimate();
  }
  modeNormalBtn.addEventListener('click', () => setTestMode('normal'));
  modeStressBtn.addEventListener('click', () => setTestMode('stress'));

  pauseBtn.addEventListener('click', async () => {
    if (!currentJobId) return;
    const endpoint = isPaused ? 'resume' : 'pause';
    await fetch(`/api/${endpoint}/${currentJobId}`, { method: 'POST' });
    isPaused = !isPaused;
    pauseBtn.textContent = isPaused ? t('resumeBtn') : t('pauseBtn');
    pauseBtn.classList.toggle('paused', isPaused);
  });

  const operatorModal = el('operatorModal');
  const operatorListEl = el('operatorList');
  const operatorSearchEl = el('operatorSearch');
  const operatorBadgeWrap = el('operatorBadgeWrap');
  let pendingRunAfterOperator = false;

  const OPERATORS_LIST = [
    { fa: 'همراه اول', en: 'MCI' },
    { fa: 'ایرانسل', en: 'Irancell' },
    { fa: 'رایتل', en: 'Rightel' },
    { fa: 'شاتل', en: 'Shatel' },
    { fa: 'آسیاتک', en: 'Asiatech' },
    { fa: 'پارس آنلاین', en: 'Pars Online' },
    { fa: 'های‌وب', en: 'HiWEB' },
    { fa: 'پیشگامان', en: 'Pishgaman' },
    { fa: 'مبین‌نت', en: 'MobinNet' },
    { fa: 'مخابرات ایران', en: 'TCI' },
    { fa: 'فن‌آوا', en: 'Fanava' },
    { fa: 'داده‌گستر عصر نوین', en: 'HiWEB' },
    { fa: 'رسپینا', en: 'Respina' },
    { fa: 'تل‌سا', en: 'Telsa' },
    { fa: 'لایزر', en: 'Laser' },
    { fa: 'افرانت', en: 'Afranet' },
    { fa: 'صبانت', en: 'Sabanet' },
    { fa: 'دیده‌بان‌نت', en: 'DidebanNet' },
    { fa: 'آپتل', en: 'Aptel', mvno: true },
    { fa: 'سامانتل', en: 'Samantel', mvno: true },
    { fa: 'شاتل موبایل', en: 'Shatel Mobile', mvno: true },
    { fa: 'آذرتل', en: 'Azartel', mvno: true },
  ];

  function operatorKey(op) { return `${op.fa} (${op.en})`; }
  function operatorLabel(op) {
    const isFa = window.SignalI18n && window.SignalI18n.getLang() === 'fa';
    const base = isFa ? `${op.fa} (${op.en})` : `${op.en} (${op.fa})`;
    return op.mvno ? `${base} — MVNO` : base;
  }

  function renderOperatorBadge() {
    if (!userOperator) { operatorBadgeWrap.innerHTML = ''; return; }
    const label = userOperator === '__other__' ? t('operatorOtherBtn') : userOperator;
    operatorBadgeWrap.innerHTML = `<div class="operator-badge">📶 ${t('operatorLbl')}: <b>${escapeHtml(label)}</b>
      <button type="button" id="operatorChangeBtn">${t('operatorChangeLbl')}</button></div>`;
    el('operatorChangeBtn').addEventListener('click', () => { pendingRunAfterOperator = false; openOperatorModal(); });
  }

  function renderOperatorList(filterText) {
    const q = (filterText || '').toLowerCase();
    operatorListEl.innerHTML = OPERATORS_LIST
      .filter(op => op.fa.includes(filterText || '') || op.en.toLowerCase().includes(q))
      .map(op => {
        const key = operatorKey(op);
        const isCurrent = key === userOperator;
        return `<div class="operator-item${isCurrent ? ' current' : ''}" data-operator="${escapeHtml(key)}">${escapeHtml(operatorLabel(op))}${isCurrent ? ' ✓' : ''}</div>`;
      })
      .join('');
  }
  operatorSearchEl.addEventListener('input', () => renderOperatorList(operatorSearchEl.value));
  operatorListEl.addEventListener('click', (e) => {
    const item = e.target.closest('.operator-item');
    if (!item) return;
    chooseOperator(item.dataset.operator);
  });
  el('operatorOtherBtn').addEventListener('click', () => chooseOperator('__other__'));

  function chooseOperator(name) {
    userOperator = name;
    localStorage.setItem('signalcheck_operator_v2', name);
    operatorModal.style.display = 'none';
    renderOperatorBadge();
    if (pendingRunAfterOperator) { pendingRunAfterOperator = false; runTests(); }
  }

  function openOperatorModal() {
    operatorSearchEl.value = '';
    renderOperatorList('');
    operatorModal.style.display = 'flex';
  }

  const PROVIDER_FA = {
    'Iran Information Technology Company PJSC': 'شرکت فناوری اطلاعات ایران',
    'Telecommunication Infrastructure Company': 'شرکت زیرساخت ارتباطات',
    'Mobin Net Communication Company': 'شرکت ارتباطات مبین‌نت',
    'Respina Networks & Beyond PJSC': 'شرکت شبکه‌های رسپینا',
    'Afranet': 'افرانت',
    "Tose'h Fanavari Ertebabat Pasargad Arian Co. PJS": 'شرکت توسعه فناوری ارتباطات پاسارگاد آریان',
    'AbrArvan CDN and IaaS': 'ابرآروان',
    'Parsan Lin Co. PJS': 'شرکت پارسان لین',
    'Farahoosh Dena PLC': 'شرکت فراهوش دنا',
    'GOSTARESH-E-ERTEBATAT-E MABNA COMPANY': 'شرکت گسترش ارتباطات مبنا',
    'Khalij Fars Ettela Resan LTD': 'خلیج فارس اطلاع‌رسان',
    'Faraso Samaneh Pasargad Ltd.': 'فراسو سامانه پاسارگاد',
    'Sefroyek Pardaz Engineering PJSC': 'مهندسی صفرویک پردازش',
    'Fanava Group': 'گروه فن‌آوا',
    'Hamara System Tabriz Engineering Company': 'مهندسی هامارا سیستم تبریز',
    'University of Tehran': 'دانشگاه تهران',
    'Datak Company LLC': 'شرکت داتک',
    'Sepanta Communication Development Co. Ltd': 'شرکت توسعه ارتباطات سپنتا',
    'Institute for Research in Fundamental Sciences': 'پژوهشگاه دانش‌های بنیادی',
    'Sharif University Of Technology': 'دانشگاه صنعتی شریف',
    'ANDISHE SABZ KHAZAR CO. P.J.S.': 'شرکت اندیشه سبز خزر',
    'Bozorg Net-e Aria': 'بزرگ‌نت آریا',
    'IRIB (Islamic Republic of Iran Broadcasting)': 'صداوسیمای جمهوری اسلامی ایران',
    'Green Web Samaneh Novin PJSC': 'شرکت گرین وب سامانه نوین',
    'Vandad Vira Hooman LLC': 'شرکت ونداد ویرا هومن',
    'Pejvak Ertebatat Atiyeh Roshan Company (P.J.S.)': 'شرکت پژواک ارتباطات آتیه روشن',
    'Noavaran Fan Avazeh (Digikala)': 'نوآوران فن آوازه (دیجی‌کالا)',
    'Homaye Jahan Nama Co.': 'شرکت همای جهان‌نما',
    'Shiraz University': 'دانشگاه شیراز',
  };

  const PUBLIC_DNS_LIST = [
    { ip: '1.1.1.1', name: 'Cloudflare', label_en: 'Privacy Focused', label_fa: 'حریم خصوصی' },
    { ip: '1.0.0.1', name: 'Cloudflare (2)', label_en: 'Privacy Focused', label_fa: 'حریم خصوصی' },
    { ip: '8.8.8.8', name: 'Google', label_en: 'Fast & Reliable', label_fa: 'سریع و پایدار' },
    { ip: '8.8.4.4', name: 'Google (2)', label_en: 'Fast & Reliable', label_fa: 'سریع و پایدار' },
    { ip: '9.9.9.9', name: 'Quad9', label_en: 'Blocks Malware', label_fa: 'ضد بدافزار' },
    { ip: '149.112.112.112', name: 'Quad9 (2)', label_en: 'Blocks Malware', label_fa: 'ضد بدافزار' },
    { ip: '208.67.222.222', name: 'OpenDNS', label_en: 'Family Safe', label_fa: 'مناسب خانواده' },
    { ip: '208.67.220.220', name: 'OpenDNS (2)', label_en: 'Family Safe', label_fa: 'مناسب خانواده' },
    { ip: '94.140.14.14', name: 'AdGuard', label_en: 'Ad Blocking', label_fa: 'مسدودساز تبلیغ' },
    { ip: '94.140.15.15', name: 'AdGuard (2)', label_en: 'Ad Blocking', label_fa: 'مسدودساز تبلیغ' },
    { ip: '45.90.28.0', name: 'NextDNS', label_en: 'Fully Customizable', label_fa: 'کاملاً قابل‌تنظیم' },
    { ip: '185.228.168.9', name: 'CleanBrowsing', label_en: 'Family Filter', label_fa: 'فیلتر خانواده' },
    { ip: '185.228.169.9', name: 'CleanBrowsing (2)', label_en: 'Family Filter', label_fa: 'فیلتر خانواده' },
    { ip: '76.76.2.0', name: 'Control D', label_en: 'Custom Filtering', label_fa: 'فیلتر سفارشی' },
    { ip: '64.6.64.6', name: 'Verisign', label_en: 'Privacy Focused', label_fa: 'حریم خصوصی' },
    { ip: '8.26.56.26', name: 'Comodo Secure', label_en: 'Secure DNS', label_fa: 'دی‌ان‌اس امن' },
    { ip: '156.154.70.1', name: 'Neustar', label_en: 'Secure & Fast', label_fa: 'امن و سریع' },
  ];

  let dnsSourceMode = 'manual';
  let providers = [];
  let selectedProviders = [];
  let expandedProviders = new Set();
  let orderMode = 'sequential';
  let selectedPublicDns = new Set();

  function providerDisplayName(name) {
    return (window.SignalI18n && window.SignalI18n.getLang() === 'fa') && PROVIDER_FA[name] ? PROVIDER_FA[name] : name;
  }

  const tabManualBtn = el('tabManualBtn');
  const tabProvidersBtn = el('tabProvidersBtn');
  const tabPublicDnsBtn = el('tabPublicDnsBtn');
  const manualTab = el('manualTab');
  const providersTab = el('providersTab');
  const publicDnsTab = el('publicDnsTab');
  const providerListEl = el('providerList');
  const providerSearchEl = el('providerSearch');
  const openScanOrderBtn = el('openScanOrderBtn');
  const scanOrderCount = el('scanOrderCount');
  const scanOrderModal = el('scanOrderModal');
  const selectedRangesList = el('selectedRangesList');
  const maxIpsEl = el('maxIps');
  const orderSeqBtn = el('orderSeqBtn');
  const orderRandBtn = el('orderRandBtn');
  const publicDnsListEl = el('publicDnsList');

  openScanOrderBtn.addEventListener('click', () => {
    renderSelectedRanges();
    scanOrderModal.style.display = 'flex';
  });
  el('scanOrderDoneBtn').addEventListener('click', () => { scanOrderModal.style.display = 'none'; });

  function activateTab(mode) {
    dnsSourceMode = mode;
    tabManualBtn.classList.toggle('active', mode === 'manual');
    tabProvidersBtn.classList.toggle('active', mode === 'providers');
    tabPublicDnsBtn.classList.toggle('active', mode === 'publicdns');
    manualTab.style.display = mode === 'manual' ? 'block' : 'none';
    providersTab.style.display = mode === 'providers' ? 'block' : 'none';
    publicDnsTab.style.display = mode === 'publicdns' ? 'block' : 'none';
    updateTestsEstimate();
  }
  tabManualBtn.addEventListener('click', () => activateTab('manual'));
  tabProvidersBtn.addEventListener('click', () => activateTab('providers'));
  tabPublicDnsBtn.addEventListener('click', () => activateTab('publicdns'));

  orderSeqBtn.addEventListener('click', () => {
    orderMode = 'sequential';
    orderSeqBtn.classList.add('active');
    orderRandBtn.classList.remove('active');
  });
  orderRandBtn.addEventListener('click', () => {
    orderMode = 'random';
    orderRandBtn.classList.add('active');
    orderSeqBtn.classList.remove('active');
  });

  function renderPublicDnsList() {
    publicDnsListEl.innerHTML = PUBLIC_DNS_LIST.map((d) => {
      const checked = selectedPublicDns.has(d.ip);
      const label = (window.SignalI18n && window.SignalI18n.getLang() === 'fa') ? d.label_fa : d.label_en;
      return `<label class="provider-item-row public-dns-row">
        <input type="checkbox" data-dns-ip="${escapeHtml(d.ip)}" ${checked ? 'checked' : ''}>
        <span class="p-name">${escapeHtml(d.name)}</span>
        <span class="dns-ip-mono">${escapeHtml(d.ip)}</span>
        <span class="dns-tag">${escapeHtml(label)}</span>
      </label>`;
    }).join('');
  }
  publicDnsListEl.addEventListener('change', (e) => {
    const cb = e.target.closest('input[data-dns-ip]');
    if (!cb) return;
    if (cb.checked) selectedPublicDns.add(cb.dataset.dnsIp);
    else selectedPublicDns.delete(cb.dataset.dnsIp);
    updateTestsEstimate();
  });
  el('publicDnsSelectAll').addEventListener('click', () => {
    PUBLIC_DNS_LIST.forEach(d => selectedPublicDns.add(d.ip));
    renderPublicDnsList();
    updateTestsEstimate();
  });
  el('publicDnsClearAll').addEventListener('click', () => {
    selectedPublicDns.clear();
    renderPublicDnsList();
    updateTestsEstimate();
  });

  function findSelected(name) {
    return selectedProviders.find(sp => sp.name === name);
  }

  function renderProviderList(filterText) {
    const q = (filterText || '').toLowerCase();
    const filtered = providers.filter((p) => {
      const disp = providerDisplayName(p.name).toLowerCase();
      return p.name.toLowerCase().includes(q) || disp.includes((filterText || '').toLowerCase());
    });
    providerListEl.innerHTML = filtered.map((p) => {
      const sel = findSelected(p.name);
      const checked = !!sel;
      const expanded = expandedProviders.has(p.name);
      const selCount = sel ? sel.ranges.size : 0;
      const rangesHtml = expanded ? `<div class="range-sublist">` + p.ranges.map((r) => {
        const rChecked = sel ? sel.ranges.has(r) : true;
        return `<label class="range-item">
          <input type="checkbox" data-provider="${escapeHtml(p.name)}" data-range="${escapeHtml(r)}" ${rChecked ? 'checked' : ''}>
          <span>${escapeHtml(r)}</span>
        </label>`;
      }).join('') + `</div>` : '';
      return `<div class="provider-item">
          <div class="provider-item-row">
            <input type="checkbox" data-provider-toggle="${escapeHtml(p.name)}" ${checked ? 'checked' : ''}>
            <span class="p-name">${escapeHtml(providerDisplayName(p.name))}</span>
            <span class="p-count">${checked ? selCount + '/' : ''}${p.ranges.length} ${t('rangesUnit')}</span>
            <button type="button" class="expand-btn" data-expand="${escapeHtml(p.name)}">${expanded ? '▲' : '▼'}</button>
          </div>
          ${rangesHtml}
        </div>`;
    }).join('');
  }

  providerListEl.addEventListener('click', (e) => {
    const expandBtn = e.target.closest('button[data-expand]');
    if (expandBtn) {
      const name = expandBtn.dataset.expand;
      if (expandedProviders.has(name)) expandedProviders.delete(name);
      else expandedProviders.add(name);
      renderProviderList(providerSearchEl.value);
    }
  });

  providerListEl.addEventListener('change', (e) => {
    const toggleCb = e.target.closest('input[data-provider-toggle]');
    if (toggleCb) {
      const name = toggleCb.dataset.providerToggle;
      const p = providers.find(pp => pp.name === name);
      if (toggleCb.checked) {
        if (!findSelected(name)) selectedProviders.push({ name, ranges: new Set(p.ranges) });
      } else {
        selectedProviders = selectedProviders.filter(sp => sp.name !== name);
      }
      renderProviderList(providerSearchEl.value);
      renderSelectedRanges();
      return;
    }
    const rangeCb = e.target.closest('input[data-range]');
    if (rangeCb) {
      const name = rangeCb.dataset.provider;
      const range = rangeCb.dataset.range;
      let sel = findSelected(name);
      if (!sel) {
        const p = providers.find(pp => pp.name === name);
        sel = { name, ranges: new Set() };
        selectedProviders.push(sel);
      }
      if (rangeCb.checked) sel.ranges.add(range);
      else sel.ranges.delete(range);
      if (sel.ranges.size === 0) selectedProviders = selectedProviders.filter(sp => sp.name !== name);
      renderProviderList(providerSearchEl.value);
      renderSelectedRanges();
    }
  });

  providerSearchEl.addEventListener('input', () => renderProviderList(providerSearchEl.value));

  el('providerSelectAll').addEventListener('click', () => {
    providers.forEach((p) => {
      if (!findSelected(p.name)) selectedProviders.push({ name: p.name, ranges: new Set(p.ranges) });
    });
    renderProviderList(providerSearchEl.value);
    renderSelectedRanges();
  });
  el('providerClearAll').addEventListener('click', () => {
    selectedProviders = [];
    renderProviderList(providerSearchEl.value);
    renderSelectedRanges();
  });

  let dragSrcIndex = null;
  function renderSelectedRanges() {
    updateTestsEstimate();
    if (selectedProviders.length === 0) {
      openScanOrderBtn.style.display = 'none';
      scanOrderModal.style.display = 'none';
      return;
    }
    openScanOrderBtn.style.display = 'inline-block';
    scanOrderCount.textContent = `(${selectedProviders.length})`;
    selectedRangesList.innerHTML = selectedProviders.map((sp, i) => {
      const p = providers.find(pp => pp.name === sp.name);
      const total = p ? p.ranges.length : sp.ranges.size;
      return `<div class="selected-range-item" draggable="true" data-index="${i}">
        <span class="drag-handle">⠿</span>
        <span class="sr-name">${escapeHtml(providerDisplayName(sp.name))}</span>
        <span class="sr-count">${sp.ranges.size}/${total} ${t('rangesUnit')}</span>
      </div>`;
    }).join('');

    selectedRangesList.querySelectorAll('.selected-range-item').forEach((item) => {
      item.addEventListener('dragstart', () => {
        dragSrcIndex = parseInt(item.dataset.index, 10);
        item.classList.add('dragging');
      });
      item.addEventListener('dragend', () => item.classList.remove('dragging'));
      item.addEventListener('dragover', (e) => e.preventDefault());
      item.addEventListener('drop', (e) => {
        e.preventDefault();
        const dstIndex = parseInt(item.dataset.index, 10);
        if (dragSrcIndex === null || dragSrcIndex === dstIndex) return;
        const moved = selectedProviders.splice(dragSrcIndex, 1)[0];
        selectedProviders.splice(dstIndex, 0, moved);
        dragSrcIndex = null;
        renderSelectedRanges();
      });
    });
  }

  fetch('/api/ranges').then(r => r.json()).then((data) => {
    providers = data.providers || [];
    renderProviderList('');
    renderPublicDnsList();
    updateTestsEstimate();
  }).catch(() => {});

  maxIpsEl.addEventListener('input', updateTestsEstimate);
  el('domainList').addEventListener('input', updateTestsEstimate);
  el('dnsList').addEventListener('input', updateTestsEstimate);
  el('stages').addEventListener('input', updateTestsEstimate);

  window.SignalI18nExtra = () => {
    if (providers.length) { renderProviderList(providerSearchEl.value); renderSelectedRanges(); renderPublicDnsList(); }
    modeHint.textContent = t(testMode === 'stress' ? 'modeStressHint' : 'modeNormalHint');
    renderOperatorBadge();
    updateTestsEstimate();
  };

  function shuffleArr(arr) {
    const a = arr.slice();
    for (let i = a.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [a[i], a[j]] = [a[j], a[i]];
    }
    return a;
  }

  function cidrToIntRange(cidr) {
    const [base, prefixStr] = cidr.split('/');
    const prefix = parseInt(prefixStr, 10);
    const parts = base.split('.').map(Number);
    const ipInt = ((parts[0] * 16777216) + (parts[1] * 65536) + (parts[2] * 256) + parts[3]) >>> 0;
    const hostBits = 32 - prefix;
    const size = hostBits >= 32 ? 4294967296 : Math.pow(2, hostBits);
    const network = hostBits >= 32 ? 0 : (ipInt & (~(size - 1) >>> 0)) >>> 0;
    let first = network;
    let last = network + size - 1;
    if (prefix < 31) { first = network + 1; last = last - 1; }
    return { first, last, size: Math.max(0, last - first + 1) };
  }

  function intToIp(n) {
    return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
  }

  function collectOrderedRanges() {
    const list = [];
    selectedProviders.forEach((sp) => { list.push(...sp.ranges); });
    return list;
  }

  function generateCandidateIps(rangeCidrs, mode, cap) {
    const R = rangeCidrs.length;
    if (R === 0 || cap <= 0) return [];
    const ranges = mode === 'random' ? shuffleArr(rangeCidrs) : rangeCidrs;
    const meta = ranges.map((cidr) => {
      try {
        const { first, size } = cidrToIntRange(cidr);
        return { first, size, taken: 0 };
      } catch (e) {
        return { first: 0, size: 0, taken: 0 };
      }
    }).filter(m => m.size > 0);
    if (meta.length === 0) return [];

    let remaining = cap;
    const share = Math.max(1, Math.floor(cap / meta.length));
    meta.forEach((m) => { m.taken = Math.min(share, m.size); remaining -= m.taken; });

    let progress = true;
    while (remaining > 0 && progress) {
      progress = false;
      for (const m of meta) {
        if (remaining <= 0) break;
        if (m.taken < m.size) { m.taken += 1; remaining -= 1; progress = true; }
      }
    }

    let pool = [];
    meta.forEach((m) => {
      if (mode === 'random') {
        const idxs = shuffleArr(Array.from({ length: m.size }, (_, i) => i)).slice(0, m.taken);
        idxs.forEach(i => pool.push(intToIp(m.first + i)));
      } else {
        for (let i = 0; i < m.taken; i++) pool.push(intToIp(m.first + i));
      }
    });
    if (mode === 'random') pool = shuffleArr(pool);
    return pool.slice(0, cap);
  }

  function estimateServerCount() {
    if (dnsSourceMode === 'providers') {
      const rangeCidrs = collectOrderedRanges();
      if (!rangeCidrs.length) return 0;
      const cap = Math.max(10, parseInt(maxIpsEl.value, 10) || 150);
      let capacity = 0;
      for (const cidr of rangeCidrs) {
        try { capacity += cidrToIntRange(cidr).size; } catch (e) { /* skip invalid */ }
        if (capacity >= cap) break;
      }
      return Math.min(cap, capacity);
    }
    if (dnsSourceMode === 'publicdns') return selectedPublicDns.size;
    return parseList(el('dnsList').value).length;
  }

  function updateTestsEstimate() {
    const ips = estimateServerCount();
    const domains = parseList(el('domainList').value).length;
    const estEl = el('testsEstimate');
    if (!ips || !domains) { estEl.innerHTML = ''; return; }
    if (testMode === 'stress') {
      const stages = Math.max(2, parseInt(el('stages').value, 10) || 3);
      estEl.innerHTML = t('testsEstimateStages', ips, domains, stages, ips * domains * stages);
    } else {
      estEl.innerHTML = t('testsEstimate', ips, domains, ips * domains);
    }
  }

  function parseList(text) {
    return text.split(/[\n,]/).map(s => s.trim()).filter(s => s && !s.startsWith('#'));
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  }

  function mean(arr) { return arr.length ? arr.reduce((a, b) => a + b, 0) / arr.length : null; }
  function stdev(arr) {
    if (arr.length < 2) return 0;
    const m = mean(arr);
    return Math.sqrt(mean(arr.map(v => (v - m) ** 2)));
  }

  function ingestResult(data) {
    const key = data.server + '|||' + data.domain;
    if (!aggMap.has(key)) aggMap.set(key, { server: data.server, domain: data.domain, stageResults: [] });
    aggMap.get(key).stageResults.push(data);
  }

  function aggregatedRow(entry) {
    const stages = entry.stageResults;
    const latest = stages[stages.length - 1];
    const scores = stages.map(s => s.score || 0);
    const resolvedCount = stages.filter(s => s.resolved).length;
    const losses = stages.filter(s => s.resolved && s.ping && s.ping.loss != null).map(s => s.ping.loss);
    const pings = stages.filter(s => s.resolved && s.ping && s.ping.avg_ms != null).map(s => s.ping.avg_ms);
    const resolveMs = stages.filter(s => s.resolve_ms != null).map(s => s.resolve_ms);
    const ips = [...new Set(stages.filter(s => s.ip).map(s => s.ip))];

    const avgScore = Math.round(mean(scores) ?? 0);
    const scoreStdev = stdev(scores);

    let verdict;
    if (avgScore >= 75) verdict = 'excellent';
    else if (avgScore >= 50) verdict = 'good';
    else if (avgScore >= 25) verdict = 'poor';
    else verdict = 'blocked';

    return {
      server: entry.server, domain: entry.domain,
      resolved: resolvedCount > 0, ip: latest.ip || null, error: latest.error,
      ipVaries: ips.length > 1, allIps: ips,
      resolve_ms: mean(resolveMs),
      ping: { avg_ms: mean(pings), loss: losses.length ? mean(losses) : (resolvedCount > 0 ? null : 1) },
      tls: latest.tls || {},
      score: avgScore, verdict,
      stageScores: scores, stageCount: stages.length,
      stability: scores.length > 1 ? Math.max(0, 100 - scoreStdev * 2) : null,
    };
  }

  function recomputeAggregated() {
    allResults = Array.from(aggMap.values()).map(aggregatedRow);
  }

  async function runTests() {
    if (running) return;
    let servers;
    if (dnsSourceMode === 'providers') {
      const rangeCidrs = collectOrderedRanges();
      if (rangeCidrs.length === 0) { alert(t('noProvidersSelected')); return; }
      const cap = Math.max(10, parseInt(maxIpsEl.value, 10) || 150);
      servers = generateCandidateIps(rangeCidrs, orderMode, cap);
    } else if (dnsSourceMode === 'publicdns') {
      servers = Array.from(selectedPublicDns);
    } else {
      servers = parseList(el('dnsList').value);
    }
    const domains = parseList(el('domainList').value);
    if (!servers.length || !domains.length) { alert(t('alertNeedServerDomain')); return; }

    const rounds = Math.max(1, parseInt(el('rounds').value, 10) || 4);
    const timeout = Math.max(1, parseFloat(el('timeoutS').value) || 3);
    const concurrency = Math.max(1, parseInt(el('concurrency').value, 10) || 6);
    const stressOn = testMode === 'stress';
    const stages = stressOn ? Math.max(2, parseInt(el('stages').value, 10) || 3) : 1;
    const stageInterval = stressOn ? Math.max(1, parseFloat(el('stageInterval').value) || 5) : 0;

    const totalIps = servers.length;
    const totalTests = totalIps * domains.length * stages;
    const scannedServers = new Set();
    const scanStatusEl = el('scanStatus');

    function updateScanStatus(doneTests) {
      const ipsLeft = totalIps - scannedServers.size;
      const testsLeft = totalTests - doneTests;
      const testsPct = totalTests ? Math.round((doneTests / totalTests) * 100) : 0;
      scanStatusEl.style.display = 'block';
      scanStatusEl.innerHTML = `
        <div class="scan-status-row"><span>${t('scanStatusIps')}</span> <b>${scannedServers.size} ${t('scanStatusOf')} ${totalIps}</b> <span>(${ipsLeft} ${t('scanStatusLeft')})</span></div>
        <div class="scan-status-row"><span>${t('scanStatusTests')}</span> <b>${doneTests} ${t('scanStatusOf')} ${totalTests}</b> <span>(${testsLeft} ${t('scanStatusLeft')})</span></div>
        <div class="scan-status-bar"><div class="scan-status-bar-fill" style="width:${testsPct}%"></div></div>
      `;
    }
    updateScanStatus(0);

    running = true;
    isPaused = false;
    runBtn.disabled = true;
    runBtn.innerHTML = `<span class="spinner"></span>${t('runningBtn')}`;
    pauseBtn.style.display = 'inline-block';
    pauseBtn.textContent = t('pauseBtn');
    pauseBtn.classList.remove('paused');
    progressWrap.classList.add('show');
    if (window.SignalBG) window.SignalBG.setActive(true);
    if (window.LiveChart) window.LiveChart.reset();
    allResults = [];
    aggMap = new Map();
    resultsSection.style.display = 'none';
    emptyState.style.display = 'block';
    emptyState.textContent = t('runningState');
    progressFill.style.width = '0%';
    progressLabel.textContent = 'Starting…';

    const startResp = await fetch('/api/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ servers, domains, rounds, timeout, concurrency, stages, stage_interval: stageInterval }),
    });
    const { job_id, error } = await startResp.json();
    if (error) { alert(error); resetRunButton(); return; }
    currentJobId = job_id;

    const es = new EventSource('/api/stream/' + job_id);
    es.onmessage = (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.type === 'stage_start') {
        progressLabel.textContent = `Stage ${msg.stage} / ${msg.stages}…`;
      } else if (msg.type === 'result') {
        ingestResult(msg.data);
        recomputeAggregated();
        scannedServers.add(msg.data.server);
        const pct = Math.round((msg.done / msg.total) * 100);
        progressFill.style.width = pct + '%';
        const stageTxt = msg.data.stages_total > 1 ? ` (stage ${msg.data.stage}/${msg.data.stages_total})` : '';
        progressLabel.textContent = `${msg.done} / ${msg.total} tests complete${stageTxt}`;
        updateScanStatus(msg.done);
        populateDomainFilter(domains);
        renderResults();
        if (window.LiveChart) window.LiveChart.push(msg.data.score, msg.data.verdict);
      } else if (msg.type === 'done') {
        es.close();
        resetRunButton();
        progressLabel.textContent = `Done — ${allResults.length} server/domain result(s)`;
      }
    };
    es.onerror = () => {
      es.close();
      resetRunButton();
    };
  }

  function resetRunButton() {
    running = false;
    runBtn.disabled = false;
    runBtn.textContent = t('runBtn');
    pauseBtn.style.display = 'none';
    if (window.SignalBG) window.SignalBG.setActive(false);
    if (window.LiveChart) window.LiveChart.reset();
  }

  function populateDomainFilter(domains) {
    domainFilterEl.innerHTML = '<option value="__all__">All domains</option>' +
      domains.map(d => `<option value="${escapeHtml(d)}">${escapeHtml(d)}</option>`).join('');
  }

  function getFiltered() {
    let rows = allResults.slice();
    const domainF = domainFilterEl.value;
    if (domainF !== '__all__') rows = rows.filter(r => r.domain === domainF);
    const statusF = statusFilterEl.value;
    if (statusF === 'working') rows = rows.filter(r => r.resolved && (r.ping.loss ?? 1) < 1);
    if (statusF === 'excellent') rows = rows.filter(r => r.verdict === 'excellent');
    rows.sort((a, b) => sortValue(b, sortState.key) - sortValue(a, sortState.key));
    if (sortState.dir === 1) rows.reverse();
    if (statusF === 'top10') { rows.sort((a, b) => b.score - a.score); rows = rows.slice(0, 10); }
    return rows;
  }

  function strHash(s) { let h = 0; for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0; return h; }
  function sortValue(r, key) {
    switch (key) {
      case 'server': return strHash(r.server);
      case 'domain': return strHash(r.domain);
      case 'ip': return strHash(r.ip || '');
      case 'resolve_ms': return -(r.resolve_ms ?? 1e9);
      case 'ping': return r.ping.avg_ms == null ? -1e9 : -r.ping.avg_ms;
      case 'loss': return -(r.ping.loss ?? 1);
      case 'stability': return r.stability ?? -1;
      case 'verdict': return strHash(r.verdict);
      default: return r.score;
    }
  }

  function scoreColor(score) {
    if (score >= 75) return 'var(--signal)';
    if (score >= 50) return '#b7d95a';
    if (score >= 25) return 'var(--amber)';
    return 'var(--bad)';
  }
  function badgeClass(v) {
    if (v === 'excellent') return 'excellent';
    if (v === 'good') return 'good';
    if (v === 'poor') return 'poor';
    return 'bad';
  }

  function ipCell(ip, errorText, resolveMs) {
    if (!ip) return `<span class="muted">${escapeHtml(errorText || 'failed')}</span>`;
    const title = resolveMs != null ? `Resolved in ${resolveMs.toFixed(0)}ms — click to copy` : 'Click to copy';
    return `<span class="ip-chip" data-ip="${escapeHtml(ip)}" title="${title}">${escapeHtml(ip)}<span class="copy-icon">⧉</span></span>`;
  }

  function pingLossCell(r) {
    const ping = r.ping.avg_ms != null ? r.ping.avg_ms.toFixed(0) + 'ms' : '—';
    const loss = r.ping.loss != null ? (r.ping.loss * 100).toFixed(0) + '%' : '—';
    if (r.ping.avg_ms == null && r.ping.loss == null) return '<span class="muted">—</span>';
    return `${ping} <span class="muted">·</span> ${loss}`;
  }

  function serverCell(server) {
    return `<span class="server-chip" data-server="${escapeHtml(server)}" title="Click to copy">${escapeHtml(server)}<span class="copy-icon">⧉</span></span>`;
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (e) {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      let ok = false;
      try { ok = document.execCommand('copy'); } catch (_) { ok = false; }
      ta.remove();
      return ok;
    }
  }

  resultsBody.addEventListener('click', (e) => {
    const chip = e.target.closest('.ip-chip, .server-chip');
    if (!chip) return;
    const text = chip.dataset.ip !== undefined ? chip.dataset.ip : chip.dataset.server;
    copyText(text).then((ok) => {
      if (!ok) return;
      chip.classList.add('copied');
      const icon = chip.querySelector('.copy-icon');
      const prev = icon.textContent;
      icon.textContent = '✓';
      setTimeout(() => { chip.classList.remove('copied'); icon.textContent = prev; }, 1100);
    });
  });

  function tlsSummary(tls) {
    if (!tls || Object.keys(tls).length === 0) return '<span class="muted">—</span>';
    if (!tls.tcp_connect) return '<span class="muted" title="No TCP connection to this IP">no conn.</span>';
    if (tls.cert_valid && tls.status) return `<span title="Valid certificate, HTTP ${tls.status}">✓ ${tls.status}</span>`;
    if (tls.cert_valid) return '<span title="Certificate valid, no HTTP response">✓ cert</span>';
    return '<span class="muted" title="TLS handshake or certificate failed">✗ failed</span>';
  }

  function stabilityCell(r) {
    if (!r.stageCount || r.stageCount <= 1) return '<span class="muted">—</span>';
    const seq = r.stageScores.map(s => Math.round(s)).join(' → ');
    const stab = r.stability != null ? Math.round(r.stability) : null;
    return `<span title="Stage scores: ${seq}">${stab != null ? stab + '%' : '—'} <span class="muted" style="font-size:11px;">(${r.stageCount} stages)</span></span>`;
  }

  function renderSummaryBar(rows) {
    const summaryBar = el('summaryBar');
    if (!rows.length) {
      summaryBar.innerHTML = `<span class="summary-chip muted-chip">${t('noFilterMatch')}</span>`;
      return;
    }
    const counts = { excellent: 0, good: 0, poor: 0, bad: 0 };
    rows.forEach((r) => { counts[badgeClass(r.verdict)]++; });
    const labels = { excellent: 'Excellent', good: 'Good', poor: 'Poor', bad: 'Blocked' };
    const dotColor = { excellent: 'var(--signal)', good: '#b7d95a', poor: 'var(--amber)', bad: 'var(--bad)' };
    summaryBar.innerHTML = `<span class="summary-chip">${rows.length} shown</span>` +
      Object.keys(counts).filter(k => counts[k] > 0).map(k =>
        `<span class="summary-chip"><span class="dot2" style="background:${dotColor[k]}"></span>${counts[k]} ${labels[k]}</span>`
      ).join('');
  }

  function renderResults() {
    const rows = getFiltered();
    if (allResults.length === 0) {
      resultsSection.style.display = 'none';
      emptyState.style.display = 'block';
      emptyState.textContent = t('emptyState');
      return;
    }
    resultsSection.style.display = 'block';
    emptyState.style.display = 'none';
    renderSummaryBar(rows);
    resultsBody.innerHTML = rows.map((r, i) => `
      <tr class="v-${badgeClass(r.verdict)}">
        <td class="rank">${i + 1}</td>
        <td>${serverCell(r.server)}</td>
        <td title="${escapeHtml(r.domain)}">${escapeHtml(r.domain)}</td>
        <td>${ipCell(r.ip, r.error, r.resolve_ms)}</td>
        <td>${pingLossCell(r)}</td>
        <td>${tlsSummary(r.tls)}</td>
        <td>${stabilityCell(r)}</td>
        <td><div class="score-bar-wrap"><span>${r.score}</span><div class="score-bar"><div class="score-bar-fill" style="width:${r.score}%; background:${scoreColor(r.score)}"></div></div></div></td>
        <td><span class="badge ${badgeClass(r.verdict)}">${r.verdict}</span></td>
      </tr>
    `).join('');
  }

  document.querySelectorAll('#resultsTable thead th').forEach(th => {
    th.addEventListener('click', () => {
      const key = th.dataset.sort;
      if (sortState.key === key) sortState.dir *= -1; else { sortState.key = key; sortState.dir = -1; }
      renderResults();
    });
  });
  domainFilterEl.addEventListener('change', renderResults);
  statusFilterEl.addEventListener('change', renderResults);

  function download(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(a.href);
  }
  function downloadBlob(filename, blob) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(a.href);
  }
  function csvEscape(v) { const s = String(v); return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; }

  function scoreHex(score) {
    if (score >= 75) return '#4be3a0';
    if (score >= 50) return '#b7d95a';
    if (score >= 25) return '#f2b03d';
    return '#ef5b5b';
  }
  function uniqueDomains(rows) { return [...new Set(rows.map(r => r.domain))]; }

  function aggregateForSnapshot(rows) {
    const bestByServer = new Map();
    rows.forEach((r) => {
      const current = bestByServer.get(r.server);
      if (!current || r.score > current.score) bestByServer.set(r.server, r);
    });
    const list = [...bestByServer.values()].map((r) => ({
      server: r.server, domain: r.domain, ip: r.ip,
      score: r.score, avgPing: r.ping.avg_ms, avgLoss: r.ping.loss,
      verdict: r.verdict,
    }));
    list.sort((x, y) => y.score - x.score);
    return list.slice(0, 10);
  }

  function roundRectPath(ctx, x, y, w, h, r) {
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.arcTo(x + w, y, x + w, y + h, r);
    ctx.arcTo(x + w, y + h, x, y + h, r);
    ctx.arcTo(x, y + h, x, y, r);
    ctx.arcTo(x, y, x + w, y, r);
    ctx.closePath();
  }

  async function buildSnapshotCanvas(top10, meta) {
    if (document.fonts && document.fonts.ready) { try { await document.fonts.ready; } catch (_) {} }

    const W = 1080;
    const PAD = 56;
    const headerH = 210;
    const rowH = 92;
    const footerH = 100;
    const H = headerH + top10.length * rowH + footerH;

    const canvas = document.createElement('canvas');
    canvas.width = W; canvas.height = H;
    const ctx = canvas.getContext('2d');

    const bgGrad = ctx.createLinearGradient(0, 0, 0, H);
    bgGrad.addColorStop(0, '#0d141a');
    bgGrad.addColorStop(1, '#0a0f14');
    ctx.fillStyle = bgGrad;
    ctx.fillRect(0, 0, W, H);

    const glow = ctx.createRadialGradient(140, 40, 0, 140, 40, 460);
    glow.addColorStop(0, 'rgba(75,227,160,0.10)');
    glow.addColorStop(1, 'rgba(75,227,160,0)');
    ctx.fillStyle = glow;
    ctx.fillRect(0, 0, W, H);

    ctx.strokeStyle = 'rgba(255,255,255,0.03)';
    ctx.lineWidth = 1;
    for (let x = 0; x < W; x += 48) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, H); ctx.stroke(); }
    for (let y = 0; y < H; y += 48) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(W, y); ctx.stroke(); }

    ctx.fillStyle = '#4be3a0';
    ctx.font = '600 14px "IBM Plex Mono", monospace';
    ctx.fillText('SIGNAL CHECK · DNS RANKING', PAD, 52);

    ctx.fillStyle = '#e7eef1';
    ctx.font = '700 42px "IBM Plex Mono", monospace';
    ctx.fillText('Top ' + top10.length + ' DNS Servers', PAD, 100);

    ctx.fillStyle = '#8ca0aa';
    ctx.font = '400 15px "IBM Plex Sans", "Vazirmatn", sans-serif';
    const subtitleParts = [`Target: ${meta.domains}`];
    if (meta.operator) subtitleParts.push(`Operator: ${meta.operator}`);
    subtitleParts.push(meta.timestamp);
    ctx.fillText(subtitleParts.join('  ·  '), PAD, 128);

    const chartW = 280, chartH = 60, chartX = W - PAD - chartW, chartY = 46;
    top10.forEach((r, i) => {
      const bw = chartW / top10.length - 4;
      const bh = Math.max(3, (r.score / 100) * chartH);
      const bx = chartX + i * (chartW / top10.length);
      ctx.fillStyle = scoreHex(r.score);
      ctx.globalAlpha = 0.85;
      ctx.fillRect(bx, chartY + chartH - bh, bw, bh);
      ctx.globalAlpha = 1;
    });

    ctx.strokeStyle = 'rgba(255,255,255,0.08)';
    ctx.beginPath(); ctx.moveTo(PAD, headerH - 16); ctx.lineTo(W - PAD, headerH - 16); ctx.stroke();

    top10.forEach((r, i) => {
      const y = headerH + i * rowH;

      ctx.fillStyle = '#56656d';
      ctx.font = '600 13px "IBM Plex Mono", monospace';
      ctx.fillText(String(i + 1).padStart(2, '0'), PAD, y + 26);

      ctx.font = '700 21px "IBM Plex Mono", monospace';
      ctx.fillStyle = '#c298ff';
      ctx.fillText(r.server, PAD + 46, y + 30);

      ctx.font = '400 14px "IBM Plex Mono", monospace';
      ctx.fillStyle = '#6fd0ff';
      ctx.fillText(r.ip || 'unresolved', PAD + 46, y + 52);

      ctx.font = '400 13px "IBM Plex Sans", sans-serif';
      ctx.fillStyle = '#8ca0aa';
      const pingTxt = r.avgPing != null ? `${r.avgPing.toFixed(0)} ms` : '—';
      const lossTxt = r.avgLoss != null ? `${(r.avgLoss * 100).toFixed(0)}% loss` : '—';
      ctx.fillText(`ping ${pingTxt}  ·  ${lossTxt}  ·  ${r.domain}`, PAD + 46, y + 72);

      const barW = 220, barX = W - PAD - barW - 74, barY = y + 20, barH = 14;
      ctx.fillStyle = 'rgba(255,255,255,0.06)';
      roundRectPath(ctx, barX, barY, barW, barH, 7); ctx.fill();
      const sc = Math.max(0, Math.min(100, r.score));
      ctx.fillStyle = scoreHex(sc);
      roundRectPath(ctx, barX, barY, Math.max(6, barW * (sc / 100)), barH, 7); ctx.fill();

      ctx.font = '700 24px "IBM Plex Mono", monospace';
      ctx.fillStyle = '#e7eef1';
      ctx.textAlign = 'right';
      ctx.fillText(String(sc), W - PAD, barY + 44);
      ctx.font = '600 12px "IBM Plex Mono", monospace';
      ctx.fillStyle = scoreHex(sc);
      ctx.fillText(r.verdict.toUpperCase(), W - PAD, barY + 62);
      ctx.textAlign = 'left';

      if (i < top10.length - 1) {
        ctx.strokeStyle = 'rgba(255,255,255,0.05)';
        ctx.beginPath(); ctx.moveTo(PAD, y + rowH - 12); ctx.lineTo(W - PAD, y + rowH - 12); ctx.stroke();
      }
    });

    const footY = headerH + top10.length * rowH + 14;
    ctx.strokeStyle = 'rgba(75,227,160,0.25)';
    ctx.beginPath(); ctx.moveTo(PAD, footY); ctx.lineTo(W - PAD, footY); ctx.stroke();

    ctx.font = '600 13px "IBM Plex Mono", monospace';
    ctx.fillStyle = '#4be3a0';
    ctx.fillText('SIGNAL CHECK', PAD, footY + 36);
    ctx.font = '400 12px "IBM Plex Sans", sans-serif';
    ctx.fillStyle = '#56656d';
    ctx.fillText('DNS reachability, tested locally', PAD, footY + 56);

    ctx.font = '700 24px "IBM Plex Mono", monospace';
    ctx.fillStyle = '#e7eef1';
    ctx.textAlign = 'right';
    ctx.fillText('@MicroLab_SecZero', W - PAD, footY + 46);
    ctx.textAlign = 'left';

    return canvas;
  }

  function buildCsv(rows) {
    const header = ['rank','dns_server','domain','resolved_ip','resolve_ms','ping_avg_ms','loss_pct','content_check','stability_pct','stage_scores','score','verdict'];
    const lines = [header.join(',')];
    rows.forEach((r, i) => {
      lines.push([
        i + 1, csvEscape(r.server), csvEscape(r.domain), csvEscape(r.ip || ''),
        r.resolve_ms != null ? r.resolve_ms.toFixed(0) : '',
        r.ping.avg_ms != null ? r.ping.avg_ms.toFixed(1) : '',
        r.ping.loss != null ? (r.ping.loss * 100).toFixed(0) : '',
        csvEscape(tlsSummary(r.tls).replace(/<[^>]+>/g, '')),
        r.stability != null ? r.stability.toFixed(0) : '',
        csvEscape(r.stageScores && r.stageScores.length > 1 ? r.stageScores.join(';') : ''),
        r.score, r.verdict,
      ].join(','));
    });
    return lines.join('\n');
  }

  el('downloadCsv').addEventListener('click', () => {
    download('signal-check-results.csv', buildCsv(getFiltered()), 'text/csv');
  });
  el('downloadJson').addEventListener('click', () => {
    download('signal-check-results.json', JSON.stringify(getFiltered(), null, 2), 'application/json');
  });
  el('copyServers').addEventListener('click', async () => {
    const btn = el('copyServers');
    const rows = getFiltered();
    const seen = new Set();
    const servers = [];
    rows.forEach((r) => { if (!seen.has(r.server)) { seen.add(r.server); servers.push(r.server); } });
    const ok = await copyText(servers.join('\n'));
    const prev = btn.textContent;
    btn.textContent = ok ? 'Copied ✓' : 'Copy failed';
    setTimeout(() => { btn.textContent = prev; }, 1400);
  });
  el('copyResults').addEventListener('click', async () => {
    const btn = el('copyResults');
    const ok = await copyText(buildCsv(getFiltered()));
    const prev = btn.textContent;
    btn.textContent = ok ? 'Copied ✓' : 'Copy failed';
    setTimeout(() => { btn.textContent = prev; }, 1400);
  });

  el('snapshotBtn').addEventListener('click', async () => {
    const btn = el('snapshotBtn');
    const rows = getFiltered();
    if (!rows.length) { alert('No results yet — run a test first.'); return; }
    const top10 = aggregateForSnapshot(rows);
    const meta = {
      domains: uniqueDomains(rows).join(', ') || '—',
      timestamp: new Date().toLocaleString(),
      operator: userOperator ? (userOperator === '__other__' ? t('operatorOtherBtn') : userOperator) : null,
    };
    const prevText = btn.textContent;
    btn.textContent = 'Rendering…';
    btn.disabled = true;
    try {
      const canvas = await buildSnapshotCanvas(top10, meta);
      canvas.toBlob((blob) => {
        if (blob) downloadBlob(`signal-check-top10-${Date.now()}.png`, blob);
        btn.textContent = prevText;
        btn.disabled = false;
      }, 'image/png');
    } catch (e) {
      btn.textContent = 'Failed';
      setTimeout(() => { btn.textContent = prevText; btn.disabled = false; }, 1500);
    }
  });

  el('clearResults').addEventListener('click', () => {
    if (running) return;
    allResults = [];
    aggMap = new Map();
    resultsSection.style.display = 'none';
    emptyState.style.display = 'block';
    emptyState.textContent = t('emptyState');
    progressWrap.classList.remove('show');
    progressFill.style.width = '0%';
    progressLabel.textContent = t('idle');
    el('scanStatus').style.display = 'none';
    el('scanStatus').innerHTML = '';
    if (window.LiveChart) window.LiveChart.reset();
  });

  runBtn.addEventListener('click', () => {
    pendingRunAfterOperator = true;
    openOperatorModal();
  });
  renderOperatorBadge();
})();
</script>
</body>
</html>
"""


def main():
    parser = argparse.ArgumentParser(description='Signal Check — local DNS reachability tester')
    parser.add_argument('--port', type=int, default=8765, help='local port to serve on (default 8765)')
    parser.add_argument('--no-browser', action='store_true', help="don't auto-open a browser tab")
    args = parser.parse_args()

    server = ThreadingHTTPServer(('127.0.0.1', args.port), Handler)
    url = f'http://127.0.0.1:{args.port}'

    print(f'Signal Check running at {url}')
    print(f'Telegram: {TELEGRAM_CHANNEL}')
    print('Press Ctrl+C to stop.')
    if not _PING_AVAILABLE:
        print('NOTE: no "ping" command found on this system — packet loss/latency will be unavailable.')

    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print('\nStopping…')
        server.shutdown()


if __name__ == '__main__':
    main()
