"""Starting point for a custom module.

Copy this file to a new name without the leading underscore, for example
modules/page_title.py, and restart idk. It will then appear in the menu.
"""

from bs4 import BeautifulSoup

from idk import say, section

NAME = "Page title"  # menu label; the file name is used if you leave this out


def run(target, client, config):
    """Called when the module is chosen.

    target: the URL that was entered (httpx.URL)
    client: an httpx.Client already set up from the user's settings
    config: a dict of the settings, such as config["threads"]
    """
    response = client.get(target)
    soup = BeautifulSoup(response.text, "html.parser")

    section(f"Page title ({response.status_code})")
    if soup.title and soup.title.get_text(strip=True):
        # Print site content with say(): it strips terminal control characters.
        say("+", soup.title.get_text(strip=True))
    else:
        say("-", "No title")
