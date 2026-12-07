"""Push an assembled Space context (deploy/space/assemble.sh) to Hugging Face, creating the Space
on first use, and print its URL. Writes `url=` to $GITHUB_OUTPUT when run in Actions.

  HF_TOKEN=... python deploy/space/push.py <context dir> <owner/space> <git sha>
"""
import os
import sys

from huggingface_hub import HfApi


def main() -> int:
    ctx, space, sha = sys.argv[1], sys.argv[2], sys.argv[3]
    with open(os.path.join(ctx, "acre", "web", "BUILD"), "w", encoding="utf-8") as fh:
        fh.write(sha)                       # served at /api/version, so the smoke test knows it is live
    api = HfApi(token=os.environ["HF_TOKEN"])
    api.create_repo(space, repo_type="space", space_sdk="docker", exist_ok=True)
    api.upload_folder(folder_path=ctx, repo_id=space, repo_type="space",
                      commit_message=f"Deploy {sha[:7]} from GitHub Actions",
                      delete_patterns=["acre/**", "Dockerfile", "README.md"])
    host = getattr(api.space_info(space), "host", None)
    url = host or "https://" + space.replace("/", "-").replace("_", "-").replace(".", "-").lower() + ".hf.space"
    print(f"pushed {sha[:7]} to https://huggingface.co/spaces/{space}; app at {url}")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as fh:
            fh.write(f"url={url}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
