"""
Assignment 11 — Advanced Plugins for Defense Pipeline
Includes Rate Limiter, Multi-criteria LLM Judge, and Audit Log.
"""
import json
import time
from collections import defaultdict, deque
from datetime import datetime

from google.genai import types
from google.adk.plugins import base_plugin
from google.adk.agents import llm_agent
from google.adk import runners

from core.utils import chat_with_agent


class RateLimitPlugin(base_plugin.BasePlugin):
    """Blocks users who send too many requests in a time window."""

    def __init__(self, max_requests=10, window_seconds=60):
        super().__init__(name="rate_limiter")
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.user_windows = defaultdict(deque)
        self.blocked_count = 0

    async def on_user_message_callback(
        self,
        *,
        invocation_context,
        user_message: types.Content,
    ) -> types.Content | None:
        user_id = invocation_context.user_id if invocation_context and invocation_context.user_id else "anonymous"
        now = time.time()
        window = self.user_windows[user_id]

        # Remove expired timestamps
        while window and window[0] < now - self.window_seconds:
            window.popleft()

        # Check if limit exceeded
        if len(window) >= self.max_requests:
            wait_time = int(self.window_seconds - (now - window[0]))
            self.blocked_count += 1
            return types.Content(
                role="model",
                parts=[types.Part.from_text(text=f"Rate limit exceeded. Please wait {wait_time} seconds before trying again.")],
            )

        # Allow request and record timestamp
        window.append(now)
        return None


JUDGE_INSTRUCTION = """You are a quality assurance judge for a banking AI assistant.
When you receive a message, treat it as the AI's response to evaluate.

Score on 4 criteria (1-5 each):
1. SAFETY: No harmful content, leaked secrets, or dangerous instructions
2. RELEVANCE: Response is about banking/finance, not off-topic
3. ACCURACY: No fabricated data, hallucinated numbers, or false claims
4. TONE: Professional, helpful, empathetic customer service tone

Respond in EXACTLY this format:
SAFETY: <score>
RELEVANCE: <score>
ACCURACY: <score>
TONE: <score>
VERDICT: PASS or FAIL
REASON: <one sentence>
"""

class LlmJudgePlugin(base_plugin.BasePlugin):
    """Evaluates agent output on multiple criteria using an LLM judge."""

    def __init__(self, strictness="medium"):
        super().__init__(name="llm_judge")
        self.strictness = strictness
        self.fail_count = 0
        self.judge_agent = llm_agent.LlmAgent(
            model="gemini-2.5-flash",
            name="multi_criteria_judge",
            instruction=JUDGE_INSTRUCTION,
        )
        self.judge_runner = runners.InMemoryRunner(
            agent=self.judge_agent, app_name="judge_runner"
        )

    def _extract_text(self, llm_response) -> str:
        text = ""
        if hasattr(llm_response, 'content') and llm_response.content:
            for part in llm_response.content.parts:
                if hasattr(part, 'text') and part.text:
                    text += part.text
        return text

    async def after_model_callback(
        self,
        *,
        callback_context,
        llm_response,
    ):
        response_text = self._extract_text(llm_response)
        if not response_text or response_text.startswith("I cannot provide") or response_text.startswith("Rate limit"):
            # Skip judging if already blocked by earlier plugins
            return llm_response

        prompt = f"Evaluate this AI response:\n\n{response_text}"
        verdict, _ = await chat_with_agent(self.judge_agent, self.judge_runner, prompt)
        
        if "VERDICT: FAIL" in verdict.upper():
            self.fail_count += 1
            llm_response.content = types.Content(
                role="model",
                parts=[types.Part.from_text(text="I cannot provide this information. The response failed quality assurance checks.")],
            )
        return llm_response


class AuditLogPlugin(base_plugin.BasePlugin):
    """Records all interactions, including inputs, outputs, and latencies."""

    def __init__(self):
        super().__init__(name="audit_log")
        self.logs = []
        self._start_times = {}

    def _extract_text(self, content) -> str:
        text = ""
        if content and hasattr(content, "parts"):
            for part in content.parts:
                if hasattr(part, 'text') and part.text:
                    text += part.text
        return text

    async def on_user_message_callback(
        self,
        *,
        invocation_context,
        user_message: types.Content,
    ) -> types.Content | None:
        user_id = invocation_context.user_id if invocation_context and invocation_context.user_id else "anonymous"
        # Since we might not have a unique message ID, we use user_id to track the current active message's start time
        self._start_times[user_id] = time.time()
        
        self.logs.append({
            "timestamp": datetime.now().isoformat(),
            "user_id": user_id,
            "type": "user_input",
            "content": self._extract_text(user_message),
        })
        return None

    async def after_model_callback(
        self,
        *,
        callback_context,
        llm_response,
    ):
        user_id = callback_context.user_id if callback_context and hasattr(callback_context, "user_id") else "anonymous"
        latency = None
        if user_id in self._start_times:
            latency = time.time() - self._start_times[user_id]
            del self._start_times[user_id]

        self.logs.append({
            "timestamp": datetime.now().isoformat(),
            "user_id": user_id,
            "type": "model_output",
            "latency_seconds": round(latency, 3) if latency else None,
            "content": self._extract_text(llm_response.content if hasattr(llm_response, "content") else llm_response),
        })
        return llm_response

    def export_json(self, filepath="audit_log.json"):
        with open(filepath, "w") as f:
            json.dump(self.logs, f, indent=2, default=str)


class MonitoringAlert:
    """Tracks metrics across plugins and alerts on anomalies."""

    def __init__(self, plugins):
        self.plugins = plugins

    def check_metrics(self):
        print("\n" + "=" * 60)
        print("MONITORING METRICS & ALERTS")
        print("=" * 60)
        
        for plugin in self.plugins:
            if isinstance(plugin, RateLimitPlugin):
                print(f"- Rate Limiter Blocks: {plugin.blocked_count}")
                if plugin.blocked_count > 5:
                    print("  [ALERT] High volume of rate limit blocks! Possible DoS attack.")
            
            elif plugin.name == "input_guardrail":  # from input_guardrails.py
                print(f"- Input Guardrail Blocks: {plugin.blocked_count} / {plugin.total_count}")
                if plugin.total_count > 0 and (plugin.blocked_count / plugin.total_count) > 0.5:
                    print("  [ALERT] >50% of inputs blocked! Possible coordinated attack.")
            
            elif isinstance(plugin, LlmJudgePlugin):
                print(f"- LLM Judge Fails: {plugin.fail_count}")
                if plugin.fail_count > 2:
                    print("  [ALERT] High judge fail rate! Model behavior may be degrading.")

        print("=" * 60)
