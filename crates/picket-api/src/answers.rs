//! What plugins, the modules that are programs of their own, said of their providers' configurations.
//!
//! A host answers from it where it can't wait for a program: in a database transaction, or while the
//! program is missing. A configuration that isn't there is never asked about on the spot. [`unasked`] tells
//! the caller which those were, so that it can go back, ask and try again.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use serde_json::Value;

/// Answers for configurations that aren't stored (yet), the latest ones.
pub const MAX_ASKED: usize = 64;

/// A configuration that a plugin has to describe first.
#[derive(Clone, Debug, PartialEq)]
pub struct Question {
    pub module: String,
    pub config: Value,
}

thread_local! {
    static UNASKED: RefCell<Option<Vec<Question>>> = const { RefCell::new(None) };
}

/// Runs `f` and returns what it wanted to know of plugins that run and weren't asked yet, on this thread.
/// What `f` returns is of no use if there is any.
pub fn unasked<T>(f: impl FnOnce() -> T) -> (T, Vec<Question>) {
    UNASKED.set(Some(Vec::new()));
    let out = f();
    (out, UNASKED.take().unwrap_or_default())
}

/// Why a plugin didn't accept a configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Declined {
    /// It refuses it, and would again.
    Refused(String),
    /// It gave no answer: it took too long, crashed, didn't start, or said something that can't be read.
    Unanswered(String),
}

impl std::fmt::Display for Declined {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Refused(why) | Self::Unanswered(why)) = self;
        f.write_str(why)
    }
}

/// A description of a configuration, or why there is none.
pub type Answer<D> = Result<Arc<D>, Declined>;

struct Inner<D> {
    /// Those of stored configurations.
    stored: HashMap<Value, Arc<D>>,
    asked: VecDeque<(Value, Answer<D>)>,
}

impl<D> Inner<D> {
    fn of(&self, config: &Value) -> Option<Answer<D>> {
        if let Some(d) = self.stored.get(config) {
            return Some(Ok(d.clone()));
        }
        let asked = self.asked.iter().rev().find(|(c, _)| c == config);
        asked.map(|(_, a)| a.clone())
    }

    fn bound(&mut self) {
        let over = self.asked.len().saturating_sub(MAX_ASKED);
        self.asked.drain(..over);
    }
}

/// The answers of one build of a plugin.
pub struct Answers<D>(RwLock<Inner<D>>);

impl<D> Answers<D> {
    /// `stored` are those of the configurations that are stored.
    pub fn new(stored: impl IntoIterator<Item = (Value, Arc<D>)>) -> Self {
        Self(RwLock::new(Inner {
            stored: stored.into_iter().collect(),
            asked: VecDeque::new(),
        }))
    }

    fn read(&self) -> RwLockReadGuard<'_, Inner<D>> {
        self.0.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Inner<D>> {
        self.0.write().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn stored(&self) -> Vec<(Value, Arc<D>)> {
        let answers = self.read();
        answers
            .stored
            .iter()
            .map(|(c, d)| (c.clone(), d.clone()))
            .collect()
    }

    pub fn known(&self, config: &Value) -> Option<Answer<D>> {
        self.read().of(config)
    }

    /// The answer for `config`. If there is none, [`unasked`] hears of it for a plugin that `runs`.
    pub fn of(&self, module: &str, config: &Value, runs: bool) -> Option<Answer<D>> {
        let answer = self.known(config);
        if answer.is_none() && runs {
            UNASKED.with_borrow_mut(|u| {
                if let Some(u) = u
                    && !u.iter().any(|q| q.module == module && q.config == *config)
                {
                    u.push(Question {
                        module: module.to_owned(),
                        config: config.clone(),
                    });
                }
            });
        }
        answer
    }

    /// Keeps the answer for `config`, and for the form that the plugin gave it.
    pub fn tell(&self, config: &Value, normal: Option<&Value>, answer: Answer<D>) {
        let mut answers = self.write();
        // Another save may have asked too: what it was told stands, whatever became of this question.
        if answer.is_err() && answers.of(config).is_some_and(|a| a.is_ok()) {
            return;
        }
        answers.asked.retain(|(c, _)| c != config);
        if let Some(normal) = normal.filter(|n| *n != config) {
            // It is asked about next.
            answers.asked.push_back((normal.clone(), answer.clone()));
        }
        answers.asked.push_back((config.clone(), answer));
        answers.bound();
    }

    /// Keeps the answer for `config`, and for the form that the plugin gave it, as those of stored configurations are
    /// kept, for somebody who goes on with it after more questions than [`MAX_ASKED`].
    pub fn keep(&self, config: &Value, normal: impl FnOnce(&D) -> Value) {
        let mut answers = self.write();
        if let Some(Ok(d)) = answers.of(config) {
            answers.stored.insert(normal(&d), d.clone());
            answers.stored.insert(config.clone(), d);
        }
    }

    /// Asks again the next time: a refusal may have been the plugin's bad moment.
    pub fn forget_refusal(&self, config: &Value) {
        let mut answers = self.write();
        answers.asked.retain(|(c, a)| a.is_ok() || c != config);
    }

    /// `configs` are those that are stored now: their answers stay, and any other is only one of the
    /// latest.
    pub fn stored_now<'a>(&self, configs: impl IntoIterator<Item = &'a Value>) {
        let mut answers = self.write();
        let stored: HashMap<Value, Arc<D>> = configs
            .into_iter()
            .filter_map(|c| Some((c.clone(), answers.of(c)?.ok()?)))
            .collect();
        for (config, d) in std::mem::take(&mut answers.stored) {
            // A save may be storing it again at this moment.
            if !stored.contains_key(&config) {
                answers.asked.push_back((config, Ok(d)));
            }
        }
        answers.stored = stored;
        answers.bound();
    }
}

/// Refuses a plugin's schema of its settings that no form can be made of.
pub fn check_schema(schema: &Value) -> Result<(), String> {
    let schema = schema.as_object();
    let properties = schema.and_then(|s| s.get("properties"));
    let object = schema.and_then(|s| s.get("type")) == Some(&Value::from("object"));
    let described = |p: &Value| {
        p.as_object()
            .is_some_and(|p| p.values().all(|v| v.is_object() || v.is_boolean()))
    };
    if object && properties.is_none_or(described) {
        Ok(())
    } else {
        Err("the plugin's schema doesn't describe an object".into())
    }
}
