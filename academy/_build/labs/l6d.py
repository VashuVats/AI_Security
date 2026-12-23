from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training
model = prepare_model_for_kbit_training(model)
config = LoraConfig(r=16, lora_alpha=32, lora_dropout=0.05, task_type="CAUSAL_LM",
                    target_modules=["q_proj", "k_proj", "v_proj", "o_proj"])     # adapters on the attention layers
model = get_peft_model(model, config)
model.print_trainable_parameters()

def encode(text, answer):
    prompt = tok.apply_chat_template(messages(text), tokenize=False, add_generation_prompt=True)
    full   = tok.apply_chat_template(messages(text, answer), tokenize=False)
    p_ids  = tok(prompt, add_special_tokens=False)["input_ids"]
    f_ids  = tok(full, add_special_tokens=False)["input_ids"]
    labels = [-100] * len(p_ids) + f_ids[len(p_ids):]      # only learn to write the answer, not the prompt
    return torch.tensor(f_ids), torch.tensor(labels)
train_set = [encode(t, a) for t, a in train]
