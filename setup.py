"""
Setup script for Bleep - The friendly BLE scanner.
"""
from setuptools import setup, find_packages
from pathlib import Path

# Read README for long description
readme_file = Path(__file__).parent / 'README.md'
long_description = readme_file.read_text(encoding='utf-8') if readme_file.exists() else ''

# Read requirements
requirements_file = Path(__file__).parent / 'requirements.txt'
requirements = []
if requirements_file.exists():
    requirements = [
        line.strip()
        for line in requirements_file.read_text(encoding='utf-8').splitlines()
        if line.strip() and not line.startswith('#')
    ]

setup(
    name='bleep',
    version='1.0.0',
    description='The friendly BLE scanner that makes Bluetooth security fun',
    long_description=long_description,
    long_description_content_type='text/markdown',
    author='Bleep Team',
    author_email='your.email@example.com',
    url='https://github.com/yourusername/bleep',
    license='MIT',
    
    packages=find_packages(where='src'),
    package_dir={'': 'src'},
    
    python_requires='>=3.8',
    install_requires=requirements,
    
    classifiers=[
        'Development Status :: 5 - Production/Stable',
        'Intended Audience :: Developers',
        'Intended Audience :: Information Technology',
        'Intended Audience :: System Administrators',
        'License :: OSI Approved :: MIT License',
        'Operating System :: OS Independent',
        'Programming Language :: Python :: 3',
        'Programming Language :: Python :: 3.8',
        'Programming Language :: Python :: 3.9',
        'Programming Language :: Python :: 3.10',
        'Programming Language :: Python :: 3.11',
        'Programming Language :: Python :: 3.12',
        'Topic :: Security',
        'Topic :: System :: Networking',
        'Topic :: System :: Hardware',
    ],
    
    keywords='bluetooth ble security scanner passive audit gatt bleep',
    
    project_urls={
        'Bug Reports': 'https://github.com/yourusername/bleep/issues',
        'Source': 'https://github.com/yourusername/bleep',
        'Documentation': 'https://github.com/yourusername/bleep#readme',
    },
    
    include_package_data=True,
    package_data={
        '': ['config/*.json'],
    },
)

