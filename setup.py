from setuptools import setup
setup(
    name="linux-doctor",
    version="1.0.0",
    description="Linux System Diagnostics & Optimization Tool",
    py_modules=["linux_doctor"],
    python_requires=">=3.8",
    entry_points={"console_scripts": ["linux-doctor=linux_doctor:main"]},
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Environment :: Console",
        "Intended Audience :: System Administrators",
        "License :: OSI Approved :: MIT License",
        "Operating System :: POSIX :: Linux",
    ],
)
