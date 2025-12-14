from setuptools import setup, find_packages

setup(
    name="idor-finder",
    version="1.0.0",
    description="Advanced request-centric, ownership-aware IDOR scanner",
    author="IDOR Finder Project",
    packages=find_packages(),
    include_package_data=True,
    install_requires=[
        "aiohttp==3.9.1",
        "beautifulsoup4==4.12.2",
        "customtkinter==5.2.1",
        "loguru==0.7.2",
        "PyYAML==6.0.1",
        "requests==2.31.0",
        "validators==0.22.0",
    ],
    entry_points={
        "console_scripts": [
            "idor-finder=IDOR_Finder.cli.main:main",
        ]
    },
    python_requires=">=3.9",
)
