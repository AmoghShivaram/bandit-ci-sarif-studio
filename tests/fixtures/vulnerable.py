import subprocess


def list_folder(name):
    # Shell injection: name comes straight from the caller.
    subprocess.call("ls " + name, shell=True)
