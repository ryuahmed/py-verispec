import requests


def fetch_and_save(url: str) -> None:
    response = requests.get(url)
    with open("output.txt", "w") as f:
        f.write(response.text)