"""Intentionally vulnerable Python app for demo scans. DO NOT IMPORT."""
import hashlib
import os
import pickle
import subprocess

import openai

OPENAI_API_KEY = "sk-abcdef1234567890abcdef1234567890abcdef"


def run(cmd: str) -> str:
    return subprocess.run(cmd, shell=True, capture_output=True).stdout.decode()


def execute(code: str):
    return eval(code)


def restore(blob: bytes):
    return pickle.loads(blob)


def md5_of(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest()


def llm_step(user_input: str):
    response = openai.ChatCompletion.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": user_input}],
    )
    return exec(response.choices[0].message.content)


def shell_via_llm(prompt: str):
    completion = openai.ChatCompletion.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": prompt}],
    )
    return subprocess.run(completion.choices[0].message.content, shell=True)
