import threading
import asyncio
import queue
import customtkinter as ctk

from IDOR_Finder.core.detector import IDORDetector


class IDORFinderGUI(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("IDOR Finder")
        self.geometry("900x600")

        self._build_ui()

        self.worker_thread = None
        self.result_queue = queue.Queue()

    def _build_ui(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(2, weight=1)

        ctk.CTkLabel(self, text="Target URL").grid(row=0, column=0, padx=10, pady=10, sticky="w")
        self.target_entry = ctk.CTkEntry(self, width=500)
        self.target_entry.grid(row=0, column=1, padx=10, pady=10, sticky="ew")

        ctk.CTkLabel(self, text="Concurrency").grid(row=1, column=0, padx=10, pady=10, sticky="w")
        self.concurrency_entry = ctk.CTkEntry(self, width=100)
        self.concurrency_entry.insert(0, "3")
        self.concurrency_entry.grid(row=1, column=1, padx=10, pady=10, sticky="w")

        self.start_button = ctk.CTkButton(self, text="Start Scan", command=self.start_scan)
        self.start_button.grid(row=0, column=2, padx=10, pady=10)

        self.output = ctk.CTkTextbox(self, wrap="word")
        self.output.grid(row=2, column=0, columnspan=3, padx=10, pady=10, sticky="nsew")

    def log(self, text: str):
        self.output.insert("end", text + "\n")
        self.output.see("end")

    def start_scan(self):
        if self.worker_thread and self.worker_thread.is_alive():
            return

        self.output.delete("1.0", "end")

        target = self.target_entry.get().strip()
        if not target:
            self.log("Target URL is required.")
            return

        try:
            concurrency = int(self.concurrency_entry.get())
        except ValueError:
            concurrency = 3

        self.start_button.configure(state="disabled")
        self.log("Starting scan...")

        self.worker_thread = threading.Thread(
            target=self._run_scan,
            args=(target, concurrency),
            daemon=True,
        )
        self.worker_thread.start()
        self.after(200, self._poll_results)

    def _run_scan(self, target: str, concurrency: int):
        async def runner():
            detector = IDORDetector(
                base_url=target,
                concurrency=concurrency,
            )
            return await detector.scan(target)

        try:
            results = asyncio.run(runner())
            self.result_queue.put(("done", results))
        except Exception as e:
            self.result_queue.put(("error", str(e)))

    def _poll_results(self):
        try:
            kind, payload = self.result_queue.get_nowait()
        except queue.Empty:
            self.after(200, self._poll_results)
            return

        if kind == "error":
            self.log(f"Error: {payload}")
        else:
            if not payload:
                self.log("No IDOR vulnerabilities found.")
            for i, v in enumerate(payload, 1):
                self.log("-" * 50)
                self.log(f"{i}. URL: {v.url}")
                self.log(f"   Parameter: {v.parameter}")
                self.log(f"   Tested Value: {v.tested_value}")
                self.log(f"   Severity: {v.severity}")
                self.log(f"   Confidence: {v.confidence}")

        self.start_button.configure(state="normal")

    def run(self):
        self.mainloop()


def run_gui():
    app = IDORFinderGUI()
    app.run()


if __name__ == "__main__":
    run_gui()
