//! 主配置、节点和规则提供者共用的 YAML 入口。大小上限由各自的调用方检查。
use crate::config::invalid;
use serde_yaml_ng::{Mapping, Value};
use std::io;

pub(crate) fn parse(data: &[u8]) -> io::Result<Value> {
    // 反序列化时库已解析 & 和 *，也会检查未知别名、递归和引用次数。
    let mut tree = serde_yaml_ng::from_slice(data).map_err(|e| {
        io::Error::other(format!(
            "invalid YAML near line {}",
            e.location().map_or(0, |l| l.line())
        ))
    })?;
    expand(&mut tree)?;
    Ok(tree)
}

// serde_yaml_ng 0.10 的 apply_merge 先合并父映射，模板自己继承的 << 会被当作
// 普通键拷进父映射。必须先展开每个来源，否则后一个来源会抢先填入继承的字段。
fn expand(value: &mut Value) -> io::Result<()> {
    match value {
        Value::Mapping(map) => {
            for child in map.values_mut() {
                expand(child)?;
            }
            match map.shift_remove("<<") {
                Some(Value::Sequence(sources)) => {
                    for source in sources {
                        inherit(map, source)?;
                    }
                }
                Some(source) => inherit(map, source)?,
                None => {}
            }
        }
        Value::Sequence(items) => {
            for item in items {
                expand(item)?;
            }
        }
        Value::Tagged(tagged) => expand(&mut tagged.value)?,
        _ => {}
    }
    Ok(())
}

fn inherit(dest: &mut Mapping, source: Value) -> io::Result<()> {
    let Value::Mapping(fields) = source else {
        return Err(invalid("invalid YAML merge key"));
    };
    // YAML 1.1 浅合并：显式字段（含 null）优先，其次按列表从左到右，只补缺失的键。
    for (key, value) in fields {
        dest.entry(key).or_insert(value);
    }
    Ok(())
}
